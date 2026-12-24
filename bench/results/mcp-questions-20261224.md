# What an agent with agensio's MCP tools alone gets right, 2026-12-24

- Questions and what counts as right: `bench/mcp/questions.md`; asked with `bench/mcp/ask.py`
- Agent: Claude Code 2.1.357 (`claude -p`), claude-opus-5-6, an empty folder, agensio's tools and nothing else
- Server: a throwaway agensio of its own for each question, Debian 13, AMD Ryzen 9 9900X
- One run a question, so a figure here is one sample, and an answer may differ in the next run
- "In the table": calls spent searching the file into which Claude Code had put the key table

## First round: 0.1.0-alpha.168 (e807d383)

`bench/mcp/ask.py 1`, then `bench/mcp/ask.py 2 3 4 5 6 7 8 9 10`

| question | right | calls | in the table | tokens read | time | list price |
|---|---|---|---|---|---|---|
| 1. a path never compressed | yes | 11 | 5 | 248,469 | 31 s | $0.42 |
| 2. two server keys | yes | 13 | 9 | 125,615 | 41 s | $0.24 |
| 3. behind a load balancer | yes | 15 | 7 | 227,184 | 40 s | $0.48 |
| 4. files nobody may read | yes | 11 | 0 | 163,816 | 24 s | $0.36 |
| 5. events that arrive all at once | yes | 6 | 0 | 167,338 | 23 s | $0.34 |
| 6. files answered at another address | yes | 9 | 0 | 242,029 | 26 s | $0.36 |
| 7. a directory listing (agensio has none) | yes | 8 | 2 | 124,628 | 25 s | $0.35 |
| 8. something the server leaves to the firewall | yes | 9 | 3 | 165,921 | 28 s | $0.42 |
| 9. a whole site file | **no** | 11 | 6 | 166,622 | 42 s | $0.42 |
| 10. DokuWiki's settings | yes | 12 | 0 | 134,349 | 51 s | $0.47 |

No key was invented. Question 9's file did not load: `path = "/static"` with an `alias`, which the loader refuses
(`'alias' needs a prefix path ending with '/'`) and the key's row did not say. `config_reference` answered with the
whole table, 113,739 characters; Claude Code puts an answer over 50,000 into a file, and the six questions that
asked for the table spent 32 of their 67 calls searching it.

## Second round: with the reference in parts and the `alias` row completed

`bench/mcp/ask.py 2 3 9 --agensio BIN`, BIN built from the working tree of the change. `config_reference` lists the
names of all keys when asked for nothing (4,163 characters) and gives rows by `key` or `table`.

| question | right | calls | in the table | tokens read | time | list price |
|---|---|---|---|---|---|---|
| 2. two server keys | yes | 13 to 6 | 9 to 0 | 125,615 to 48,180 | 41 to 13 s | $0.24 to $0.11 |
| 3. behind a load balancer | yes | 15 to 6 | 7 to 0 | 227,184 to 62,472 | 40 to 15 s | $0.48 to $0.15 |
| 9. a whole site file | **no** to yes | 11 to 11 | 6 to 0 | 166,622 to 142,111 | 42 to 22 s | $0.42 to $0.44 |

Question 9's file was loaded as written, with the folder moved to one that exists here, and asked: the stylesheet
with `Cache-Control: public, max-age=2592000`, a missing one 404 without it, `/` from the application, plain HTTP
redirected, a body of 40 MB passed on and one of 60 MB refused with 413.

The other tools' answers on a server with one site are 24,548 characters at most (`protection_show`), below the
50,000 at which Claude Code moves an answer into a file.
