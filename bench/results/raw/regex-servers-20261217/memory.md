PCRE2 10.46 2025-08-27

| pattern | linre | PCRE2 | PCRE2 with its JIT code | RE2, compiled | RE2, after the sixteen paths |
|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 1874 | 229 | 1406 | 2016 | 4824 |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 1501 | 213 | 1212 | 2184 | 4480 |
| `\.(?:css\|js\|png\|jpg\|gif\|svg\|woff2)$` | 3097 | 230 | 1272 | 1824 | 5360 |
| `(?:wp-login\|xmlrpc)\.php` | 2848 | 204 | 1080 | 2456 | 14744 |
| `^/api/?(.*)$` | 1169 | 181 | 818 | 1336 | 2464 |
| `(?i)^/(?:index\|home\|default)\.(?:php\|html?)$` | 2748 | 232 | 1192 | 3528 | 5064 |
| `^/[a-z]{1,500}$` | 18783 | 201 | 666 | 15064 | 59184 |
| `(?:a\|b)*a(?:a\|b){12}` | 67908 | 331 | 1310 | 1192 | 11752 |
| `(?:a\|b)*a(?:a\|b){15}` | 1208 | 370 | 1349 | 1224 | 13560 |
| the eleven shop rules, together | 23855, and 3244 for their joint table | 2719 | 18461 | 25632 | 47912 |

linre, a thread's scratch for the eleven as a set: 85694 bytes
PCRE2, the match data of the rule with nine groups: 264 bytes
