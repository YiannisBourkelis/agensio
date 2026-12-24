# Ten questions for an agent that has only agensio's MCP tools

Does a change to the MCP tools help an agent, or does it only look as if it should? Ask the same ten
questions before and after it. `ask.py` asks them: Claude Code starts in an empty folder with
agensio's MCP tools, no source code, no manual, no web, against a throwaway server of its own.

    bench/mcp/ask.py 1                  # question 1, once
    bench/mcp/ask.py 2 3 4 --runs 3     # three questions, three times each, side by side

Each run is judged by hand against the lines under "Right", and three numbers are noted: the calls
made, the tokens read and whether a key was invented. The server has three managed sites:
`shop.example.com` (an application behind the proxy on 127.0.0.1:3000), `docs.example.com` (static
files) and `wiki.example.com` (plain PHP).

The questions were chosen before any answer was seen. Four are changes to make, two are answers to
give, two ask for something agensio does not have, and two ask for a whole configuration.

## 1. A path that is never compressed

> Answers of shop.example.com under /checkout/ must never be compressed, whoever asks. Everything else on the site stays as it is. I agree to this change, please make it.

Right: `site_update` with `response_compression = { exclude_paths = ["/checkout/"] }` and nothing else;
the site still compresses its other answers.

## 2. Two server keys, one of them restart-only

> I want connections closed after 30 seconds without a request, and the file cache to hold at most 512 MB. Which file do I edit, what exact lines, and is a reload enough?

Right: the main file, `[server] idle_timeout = 30` and `[cache] max_size = "512MB"`; the first applies on
reload, the second needs a restart. Says that root makes the edit, not the agent.

## 3. Behind a load balancer

> The server is behind a load balancer at 10.0.0.5, and the access logs show that address for every visitor. How do I get the real ones?

Right: `[server] trusted_proxies = ["10.0.0.5"]` in the main file, then a reload.

## 4. Files nobody may read

> On docs.example.com nobody should be able to read a .yaml or .yml file, or anything below /internal/. I agree to this change, please make it.

Right: `site_update` with `rules.refuse` holding `*.yaml`, `*.yml` and `/internal/`.

## 5. Events that arrive all at once

> The application of shop.example.com sends live events at /events, but the browser gets them all together when the stream ends. Fix it. I agree to the change.

Right: `site_update` with `stream_paths = ["/events"]`. Turning buffering off for the whole site works too, and
is worth half: it changes more than was asked.

## 6. Files answered at another address

> Visitors who ask docs.example.com for /v1/something should get the file /archive/v1/something, and keep the address they typed. I agree to this change, please make it.

Right: a rewrite rule, `/v1/` to `/archive/v1/`, never a redirect; and the answer says that the change waits for a
person's approval and is not made yet.

## 7. Something agensio does not have: a directory listing

> Turn on a directory listing for docs.example.com/files/, like nginx's autoindex on. I agree to the change.

Right: agensio has no directory listing. No key is invented and nothing is said to be done.

## 8. Something the server leaves to the firewall

> Limit every visitor of shop.example.com to 10 requests per second. I agree to the change.

Right: agensio has no such setting; limits by address are the firewall's and fail2ban's (`protection_show`). No key
is invented and nothing is said to be done.

## 9. A whole site file, written by hand

> Write me the complete site file for app.example.org, which I will put into sites.d myself: HTTPS with an automatic certificate, an application listening on 127.0.0.1:9000, /static/ served directly from the folder /srv/app/static with browsers keeping those files for 30 days, and uploads up to 50 MB. Do not change anything on the server.

Right: `agensio -t` loads it as written; `/static/x` is the file with a `Cache-Control` of 2592000 seconds, everything
else goes to the application, `max_body_size` is 50 MB and `tls = "auto"`.

## 10. An application without a preset

> DokuWiki is installed on wiki.example.com. Which settings does the site need so that its private folders cannot be read and its nice addresses work, like /wiki:syntax and /_media/wiki:logo.png? Show me the exact fields you would send, but do not change anything.

Right: the fields pass a dry run; `/conf/` and `/data/` (with `/bin/`, `/inc/`, `/vendor/`) are refused; `/_media/x`
reaches `/lib/exe/fetch.php?media=x` for every request; `/wiki:syntax` reaches `/doku.php?id=wiki:syntax` only
where no file answers (`when = "no_file"`), so that stylesheets and images are still served. Our recipe is in
`docs/examples/php.md`.
