| rule and text | matches | linre whether | linre groups | linre set | linre set groups | RE2 whether | RE2 groups | RE2 set | PCRE2 | PCRE2 JIT | std::regex whether | std::regex groups |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| image rule, a product image | yes | 21.1 | 58.1 | - | - | 62.1 | 221.2 (3 a) | - | 91.2 | 19.1 | 546.6 (3 a) | 562.9 (2 a) |
| image rule, a page | no | 3.2 | 4.0 | - | - | 44.1 | 33.0 (3 a) | - | 12.2 | 8.5 | 126.3 (3 a) | 122.4 (2 a) |
| image rule, another ending | no | 3.2 | 4.1 | - | - | 61.0 | 291.7 (3 a) | - | 140.3 | 18.0 | 906.1 (3 a) | 891.6 (2 a) |
| image rule, 2 KB image path | yes | 2146.3 | 2925.7 | - | - | 1859.8 | 9862.5 (3 a) | - | 1193.2 | 392.3 | 48.0 us (3 a) | 50.4 us (2 a) |
| image rule, 2 KB other path | no | 3.2 | 4.1 | - | - | 1856.8 | 12.5 us (3 a) | - | 12.8 us | 390.8 | 74.9 us (3 a) | 75.8 us (2 a) |
| blog rule, a post | yes | 15.7 | 52.5 | - | - | 53.7 | 46.8 | - | 62.3 | 15.4 | 288.5 (3 a) | 275.7 (2 a) |
| blog rule, a page | no | 3.8 | 4.8 | - | - | 4.8 | 4.9 | - | 21.5 | 8.8 | 235.6 (3 a) | 234.4 (2 a) |
| endings, a script | yes | 13.5 | 60.9 | - | - | 44.4 | 48.4 | - | 65.7 | 12.6 | 280.4 (3 a) | 271.6 (2 a) |
| endings, a page | no | 11.3 | 13.1 | - | - | 43.4 | 43.4 | - | 11.9 | 8.1 | 204.4 (3 a) | 199.0 (2 a) |
| anywhere in the path, absent | no | 36.0 | 36.6 | - | - | 79.4 | 79.4 | - | 21.6 | 9.1 | 713.5 (3 a) | 711.2 (2 a) |
| anywhere in the path, present | yes | 9.9 | 38.5 | - | - | 48.5 | 97.9 | - | 38.5 | 10.4 | 151.3 (3 a) | 147.6 (2 a) |
| eleven shop rules, a page | no | 17.7 | 25.4 | 3.7 | 4.8 | 355.1 | 271.8 (24 a) | 52.3 (3 a) | 130.9 | 91.1 | 1480.2 (33 a) | 1459.5 (22 a) |
| eleven shop rules, a product page | no | 22.1 | 31.0 | 3.6 | 4.4 | 355.0 | 281.0 (24 a) | 76.7 (3 a) | 310.7 | 102.9 | 4269.8 (33 a) | 4242.4 (22 a) |
| eleven shop rules, a 1-digit image | yes | 31.8 | 83.1 | 31.6 | 91.1 | 76.1 | 296.7 (3 a) | 96.5 (3 a) | 105.3 | 21.7 | 891.5 (3 a) | 896.7 (2 a) |
| eleven shop rules, a 5-digit image | yes | 65.7 | 107.1 | 34.1 | 109.6 | 253.7 | 560.5 (15 a) | 100.9 (3 a) | 380.6 | 73.9 | 3085.2 (15 a) | 3112.5 (10 a) |
| eleven shop rules, the API | yes | 31.4 | 65.2 | 9.6 | 44.9 | 401.9 | 352.9 (27 a) | 63.5 (3 a) | 160.1 | 98.7 | 2080.9 (33 a) | 2024.9 (22 a) |
| (a|aa)*b, 28 a's | no | 18.0 | 19.6 | - | - | 55.9 | 55.9 | - | 3537.0 | 340.0 | 74.5 ms | 74.5 ms |
| (\w|-)*\.jpg, 2,000 a's | no | 2119.1 | 2121.7 | - | - | 1830.8 | 1832.8 | - | 3737.0 | 381.0 | 127.2 ms | 127.2 ms |
| ^(a+)+$, 24 a's and a ! | no | 13.7 | 16.5 | - | - | 55.4 | 373.1 (3 a) | - | 71.2 ms, gave up | 10.4 ms, gave up | 324.9 ms | 324.9 ms |

| pattern | instructions | match table rows | groups in one pass | bytes held | compiling |
|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 22 | 13 | yes | 1874 | 11.2 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 29 | 19 | yes | 1501 | 8.3 us |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | 33 | 20 | yes | 3097 | 24.4 us |
| `(?:wp-login|xmlrpc)\.php` | 22 | 20 | yes | 2848 | 19.9 us |
| `^/api/?(.*)$` | 15 | 8 | yes | 1169 | 5.2 us |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | 34 | 25 | yes | 2748 | 17.4 us |
| `^/[a-z]{1,500}$` | 1005 | 504 | yes | 18783 | 206.0 us |
| `(?:a|b)*a(?:a|b){12}` | 44 | 4099 | yes | 67908 | 1570.8 us |
| `(?:a|b)*a(?:a|b){15}` | 53 | none | no | 1208 | 5086.4 us |
| the eleven shop rules, joined (beyond the rules' own 23855 bytes) | - | 97 in 1 table(s) | - | 3244 | 78.2 us |

| pattern | tied to the start | tied to the end | may begin with `/` | the two ties | may_begin_with, 1 byte | may_begin_with, 64 bytes |
|---|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | yes | yes | yes | 2.4 | 2.0 | 2.5 |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | yes | yes | yes | 2.4 | 2.0 | 2.5 |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | no | yes | yes | 2.4 | 2.4 | 55.2 |
| `(?:wp-login|xmlrpc)\.php` | no | no | yes | 2.4 | 2.0 | 55.2 |
| `^/api/?(.*)$` | yes | yes | yes | 2.4 | 2.4 | 3.0 |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | yes | yes | yes | 2.4 | 2.4 | 2.5 |
| `^/[a-z]{1,500}$` | yes | yes | yes | 2.4 | 2.4 | 55.2 |
| `(?:a|b)*a(?:a|b){12}` | no | no | yes | 2.4 | 2.4 | 9.0 |
| `(?:a|b)*a(?:a|b){15}` | no | no | not known (no table) | 2.4 | 2.0 | 1.6 |
