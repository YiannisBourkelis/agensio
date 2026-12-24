#!/usr/bin/env python3
"""Ask questions of bench/mcp/questions.md of an agent that has only agensio's MCP tools.

    bench/mcp/ask.py N... [--runs R] [--jobs J] [--agensio BINARY] [--claude BINARY] [--model M] [--setup-only]

Every run gets a server of its own in a temporary folder: 127.0.0.1 only, no root, stopped at the end.
The client is Claude Code (`claude -p`) with the caller's own login, so a run counts towards their plan.
It starts in an empty folder with a clean environment, without settings, skills, memory, web or shell.
Read and Grep stay, because Claude Code puts a long tool answer into a file and gives the agent its name;
any other file is refused, and the report names each one that was asked for.
The raw answers go to bench/tmp/mcp-questions/.
"""
import argparse, concurrent.futures, glob, json, os, re, shutil, signal, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

MAIN = """include = ["sites.d/*.toml"]

[server]
workers = 2
pid_file = "{d}/agensio.pid"
state_dir = "{d}/state"
listen_plain = "127.0.0.1:{port}"
listen_tls = "127.0.0.1:{tls}"
acme = {{ email = "admin@example.com" }}

[cache]
max_size = "256MB"

[log]
access = "{d}/log/access.log"
error = "{d}/log/error.log"

[control]
socket = "{d}/control.sock"
sites_root = "{d}/sites"
provision = false

[response_compression]
enabled = true
"""
FIRST = """[[site]]
server_name = ["localhost"]
listen = ["127.0.0.1:{port}"]
root = "{d}/sites/localhost"
"""
FILES = {
    "docs.example.com": {"index.html": "docs", "archive/v1/page.html": "old", "files/a.pdf": "a", "internal/notes.html": "n", "config.yaml": "k: v"},
    "wiki.example.com": {"doku.php": "<?php", "index.php": "<?php", "lib/exe/fetch.php": "<?php", "lib/tpl/style.css": "a{}", "conf/local.php": "<?php", "data/pages/a.txt": "a"},
}


def question(n):
    text = open(os.path.join(HERE, "questions.md")).read()
    m = re.search(rf"(?ms)^## {n}\. (.*?)\n\n> (.*?)\n\n(Right: .*?)(?=\n\n## |\Z)", text)
    if not m:
        sys.exit(f"no question {n} in questions.md")
    return m.group(1), m.group(2), m.group(3).strip()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def free_ports():
    a, b = socket.socket(), socket.socket()
    with a, b:
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


def start_server(d, binary):
    plain, tls = free_ports()
    for sub in ("state", "log", "client", "sites/localhost"):
        os.makedirs(f"{d}/{sub}")
    shutil.copy(binary, f"{d}/agensio")
    write(f"{d}/etc/agensio.toml", MAIN.format(d=d, port=plain, tls=tls))
    write(f"{d}/etc/sites.d/localhost.toml", FIRST.format(d=d, port=plain))
    server = subprocess.Popen([f"{d}/agensio", "-c", f"{d}/etc/agensio.toml"], stdout=open(f"{d}/log/out", "w"), stderr=subprocess.STDOUT)
    for _ in range(100):
        if os.path.exists(f"{d}/control.sock"):
            break
        time.sleep(0.05)
    # The sites first, their files after: a site over a folder that holds files waits for a person's approval.
    for domain, how in (("shop.example.com", ["--app", "proxy", "--upstream", "http://127.0.0.1:3000"]),
                        ("docs.example.com", ["--app", "static"]),
                        ("wiki.example.com", ["--app", "php", "--php-socket", "unix:/run/php/php-fpm.sock"])):
        if domain in FILES:
            os.makedirs(f"{d}/sites/{domain}/web")
            how = how + ["--root", f"{d}/sites/{domain}/web"]
        r = ctl(d, "site-create", "--domain", domain, "--https", "none", "--no-user", "--yes", *how)
        if '"done"' not in r or '"pending":true' in r:
            server.terminate()
            sys.exit(f"{domain} was not made: {r}")
        for name, text in FILES.get(domain, {}).items():
            write(f"{d}/sites/{domain}/web/{name}", text)
    return server


def ctl(d, *args):
    r = subprocess.run([f"{d}/agensio", "ctl", "--socket", f"{d}/control.sock", *args], capture_output=True, text=True)
    return r.stdout + r.stderr


def changes(before, after):
    return [f"{name}: {line}" for name, text in after.items() for line in text.splitlines()
            if not line.startswith("#") and line not in before.get(name, "").splitlines()]


def site_files(d):
    return {os.path.basename(f): open(f).read() for f in sorted(glob.glob(f"{d}/etc/sites.d/*.toml"))}


def ask(d, claude, model, text, raw):
    mcp = {"mcpServers": {"agensio": {"command": f"{d}/agensio", "args": ["mcp", "--socket", f"{d}/control.sock"]}}}
    env = {"HOME": os.environ["HOME"], "USER": os.environ.get("USER", ""), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}
    cmd = [claude, "-p", text, "--model", model, "--output-format", "stream-json", "--verbose", "--strict-mcp-config", "--mcp-config", json.dumps(mcp),
           "--setting-sources", "", "--disable-slash-commands", "--tools", "Read,Grep,ToolSearch", "--allowedTools", "mcp__agensio",
           "--permission-mode", "dontAsk", "--no-session-persistence", "--max-budget-usd", "3"]
    with open(raw, "w") as out:
        subprocess.run(cmd, cwd=f"{d}/client", env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, timeout=900)


def report(raw):
    """What one raw record holds, as text: the calls, what was read, what changed on the server and the answer."""
    lines, calls, sizes, final, files, changed = [], {}, {}, {}, [], []

    def say(*parts):
        lines.append(" ".join(map(str, parts)))

    for line in open(raw):
        try:
            e = json.loads(line)
        except ValueError:
            say("  client:", line.strip()[:300])
            continue
        if e.get("type") == "system" and e.get("subtype") == "init":
            say("  tools at the start:", len(e.get("tools", [])), "| servers:", [(s["name"], s["status"]) for s in e.get("mcp_servers", [])], "| model:", e.get("model"))
        if e.get("type") == "result":
            final = e
        if e.get("type") == "server":
            changed = e["changed"]
        message = e.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        for b in content if isinstance(content, list) else []:
            if b.get("type") == "tool_use":
                calls[b["id"]] = (b["name"].removeprefix("mcp__agensio__"), json.dumps(b["input"], ensure_ascii=False))
                if b["name"] in ("Read", "Grep"):
                    files.append(b["input"].get("file_path") or b["input"].get("path") or "")
            if b.get("type") == "tool_result":
                t = b.get("content")
                sizes[b["tool_use_id"]] = (len(t if isinstance(t, str) else "".join(x.get("text", "") for x in t or [])), bool(b.get("is_error")))
    for i, (name, given) in calls.items():
        n, bad = sizes.get(i, (0, False))
        say(f"  {name:22} {n:>7} characters{' ERROR' if bad else ''}  {given[:300]}")
    if files:
        say("  files asked for:", files)
    u = final.get("usage", {})
    read = u.get("input_tokens", 0) + u.get("cache_creation_input_tokens", 0) + u.get("cache_read_input_tokens", 0)
    say(f"  calls {len(calls)}, turns {final.get('num_turns')}, tokens read {read} (of them from the cache {u.get('cache_read_input_tokens', 0)}), written {u.get('output_tokens')}, "
          f"{final.get('duration_ms', 0) / 1000:.0f} s, list price ${final.get('total_cost_usd', 0):.2f}")
    for line in changed:
        say("  now in", line)
    say("\n  ANSWER\n  " + (final.get("result") or "(none)").replace("\n", "\n  "))
    return "\n".join(lines)


def run_once(n, run, a, out):
    title, text, right = question(n)
    lines = [f"\n=== {n}. {title}, run {run}", f"  {text}", f"  {right}"]
    with tempfile.TemporaryDirectory(prefix="agensio-mcp-") as d:
        server = start_server(d, a.agensio)
        try:
            before = site_files(d)
            raw = f"{out}/{time.strftime('%Y%m%d-%H%M%S')}-q{n}-r{run}.jsonl"
            ask(d, a.claude, a.model, text, raw)
            with open(raw, "a") as f:
                f.write(json.dumps({"type": "server", "changed": changes(before, site_files(d))}) + "\n")
            lines += [f"  {os.path.relpath(raw, REPO)}", report(raw)]
        finally:
            server.terminate()
            server.wait()
            # Where Claude Code put this run's long tool answers, a folder named after ours.
            for left in glob.glob(os.path.expanduser(f"~/.claude/projects/*{os.path.basename(d).replace('_', '-')}*")):
                shutil.rmtree(left)
    return "\n".join(lines)


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # the servers are stopped then too
    found = sorted(glob.glob(os.path.expanduser("~/.vscode/extensions/anthropic.claude-code-*/resources/native-binary/claude")), key=os.path.getmtime)
    p = argparse.ArgumentParser()
    p.add_argument("n", type=int, nargs="*")
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--jobs", type=int, default=5, help="runs side by side, each with a server and ports of its own")
    p.add_argument("--agensio", default=f"{REPO}/build/agensio")
    p.add_argument("--claude", default=shutil.which("claude") or (found[-1] if found else None))
    p.add_argument("--model", default="opus")
    p.add_argument("--setup-only", action="store_true", help="start the server, print its folder and stop at the end of the input")
    p.add_argument("--read", nargs="+", metavar="FILE", help="print what these raw records hold, asking nothing")
    a = p.parse_args()
    for raw in a.read or []:
        print(f"\n=== {os.path.basename(raw)}\n{report(raw)}")
    if a.read:
        return
    if a.setup_only:
        with tempfile.TemporaryDirectory(prefix="agensio-mcp-") as d:
            server = start_server(d, a.agensio)
            try:
                print(d, flush=True)
                sys.stdin.read()
            finally:
                server.terminate()
                server.wait()
        return
    if not a.claude:
        sys.exit("no claude binary: --claude PATH")
    out = f"{REPO}/bench/tmp/mcp-questions"
    os.makedirs(out, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        for text in pool.map(lambda job: run_once(*job, a, out), [(n, run) for n in a.n for run in range(1, a.runs + 1)]):
            print(text, flush=True)


if __name__ == "__main__":
    main()
