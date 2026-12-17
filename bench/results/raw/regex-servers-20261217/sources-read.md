# Which engine each server matches with: the source files read (2026-12-17)

Each file fetched that day from the project's main branch on GitHub (raw.githubusercontent.com); the
lines are the ones the claim rests on.

| server | file | what it shows |
|---|---|---|
| nginx | `src/core/ngx_regex.c` | PCRE2: `rc = pcre2_match(re, s->data, s->len, 0, 0, ngx_regex_match_data, NULL);`. The JIT only with the directive: `ngx_conf_init_value(rcf->pcre_jit, 0);` (off unless `pcre_jit on;`), then `pcre2_jit_compile(elts[i].regex, PCRE2_JIT_COMPLETE)`. One match data for the process (`static pcre2_match_data *ngx_regex_match_data`) |
| nginx | `src/http/ngx_http_variables.c`, `ngx_http_regex_exec` | a request's captures are allocated from its pool at its first expression (`r->captures = ngx_palloc(r->pool, len * sizeof(int))`); a result below zero other than "no match" is logged at alert (`ngx_regex_exec_n " failed: %i on \"%V\" using \"%V\""`) and returns `NGX_ERROR` |
| Apache httpd | `server/util_pcre.c` (trunk and the 2.4.x branch) | PCRE2: `rc = pcre2_match((const pcre2_code *)preg->re_pcre, ...)`. The word "jit" occurs in neither file: no JIT |
| lighttpd | `src/keyvalue.c` | PCRE2: `pcre2_compile`, then `if (pcre_jit) { errcode = pcre2_jit_compile(kv->code, PCRE2_JIT_COMPLETE);`, matched with `pcre2_match(kv->code, ...)`; one match data shared by every expression |
| lighttpd | `src/mod_rewrite.c` | `const int pcre_jit = config_feature_bool(srv, "server.pcre_jit", 1);`: the JIT on unless switched off |
| Caddy | `modules/caddyhttp/matchers.go`, `MatchRegexp` | Go's `regexp`: `regexp.Compile(mre.Pattern)`, and a match is `matches := mre.compiled.FindStringSubmatch(input)`, each group then set on the request's replacer |
| Caddy | `modules/caddyhttp/rewrite/rewrite.go` | `regexp.Compile(rep.Find)` for `path_regexp` |
| HAProxy | `src/regex.c` | PCRE2; built with `USE_PCRE2_JIT`: `jit = pcre2_jit_compile(regex->reg, PCRE2_JIT_COMPLETE); if (!jit) regex->mfn = &pcre2_jit_match;` |

Not read, said from their documentation: Envoy matches with RE2 (`google_re2`), Traefik is written
in Go and uses its `regexp`.
