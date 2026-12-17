| rule and text | matches | linre whether | linre groups | linre set | linre set groups | RE2 whether | RE2 groups | RE2 set | PCRE2 | PCRE2 JIT | std::regex whether | std::regex groups |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| image rule, a product image | yes | 21.0 | 58.7 | - | - | 62.6 | 221.3 (3 a) | - | 92.2 | 19.5 | 554.8 (3 a) | 552.5 (2 a) |
| image rule, a page | no | 3.1 | 4.1 | - | - | 44.2 | 33.3 (3 a) | - | 12.4 | 8.5 | 135.3 (3 a) | 126.3 (2 a) |
| image rule, another ending | no | 3.3 | 4.1 | - | - | 61.2 | 289.3 (3 a) | - | 139.3 | 18.4 | 921.1 (3 a) | 919.4 (2 a) |
| image rule, 2 KB image path | yes | 2144.5 | 2892.9 | - | - | 1856.4 | 9841.2 (3 a) | - | 1200.1 | 394.5 | 52.2 us (3 a) | 46.8 us (2 a) |
| image rule, 2 KB other path | no | 3.3 | 4.1 | - | - | 1858.7 | 12.5 us (3 a) | - | 12.8 us | 391.2 | 75.0 us (3 a) | 74.8 us (2 a) |
| blog rule, a post | yes | 15.7 | 53.1 | - | - | 54.5 | 50.4 | - | 62.7 | 15.4 | 268.7 (3 a) | 269.4 (2 a) |
| blog rule, a page | no | 3.8 | 4.7 | - | - | 4.8 | 4.8 | - | 21.0 | 8.8 | 236.0 (3 a) | 234.7 (2 a) |
| endings, a script | yes | 13.5 | 59.9 | - | - | 44.4 | 48.1 | - | 64.3 | 12.6 | 277.9 (3 a) | 270.6 (2 a) |
| endings, a page | no | 11.3 | 13.1 | - | - | 43.3 | 43.5 | - | 11.9 | 8.1 | 203.2 (3 a) | 200.5 (2 a) |
| anywhere in the path, absent | no | 36.0 | 36.7 | - | - | 79.3 | 79.2 | - | 21.5 | 9.1 | 690.7 (3 a) | 688.7 (2 a) |
| anywhere in the path, present | yes | 10.4 | 38.3 | - | - | 49.7 | 95.7 | - | 38.3 | 10.4 | 159.2 (3 a) | 165.5 (2 a) |
| eleven shop rules, a page | no | 17.7 | 25.5 | 3.6 | 4.6 | 358.9 | 272.6 (24 a) | 53.5 (3 a) | 127.2 | 90.8 | 1543.3 (33 a) | 1505.5 (22 a) |
| eleven shop rules, a product page | no | 22.4 | 31.1 | 3.6 | 4.4 | 360.1 | 275.0 (24 a) | 76.8 (3 a) | 298.8 | 103.1 | 4248.9 (33 a) | 4274.4 (22 a) |
| eleven shop rules, a 1-digit image | yes | 32.4 | 84.4 | 31.8 | 91.8 | 76.8 | 298.9 (3 a) | 97.4 (3 a) | 100.7 | 22.0 | 951.7 (3 a) | 946.0 (2 a) |
| eleven shop rules, a 5-digit image | yes | 65.8 | 110.7 | 34.2 | 109.7 | 255.8 | 572.7 (15 a) | 100.7 (3 a) | 377.7 | 74.6 | 3147.3 (15 a) | 3166.6 (10 a) |
| eleven shop rules, the API | yes | 31.5 | 66.9 | 9.6 | 46.3 | 402.3 | 357.6 (27 a) | 64.1 (3 a) | 162.8 | 107.2 | 2074.5 (33 a) | 2069.3 (22 a) |
| (a|aa)*b, 28 a's | no | 18.0 | 19.7 | - | - | 56.4 | 56.0 | - | 3917.0 | 481.0 | 74.3 ms | 74.3 ms |
| (\w|-)*\.jpg, 2,000 a's | no | 2118.7 | 2121.2 | - | - | 1832.8 | 1836.6 | - | 5240.0 | 441.0 | 128.0 ms | 128.0 ms |
| ^(a+)+$, 24 a's and a ! | no | 13.9 | 16.4 | - | - | 54.0 | 373.1 (3 a) | - | 70.8 ms, gave up | 10.2 ms, gave up | 331.7 ms | 331.7 ms |

| pattern | instructions | match table rows | groups in one pass | bytes held | compiling |
|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 22 | 13 | yes | 1874 | 11.3 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 29 | 19 | yes | 1501 | 8.4 us |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | 33 | 20 | yes | 3097 | 24.9 us |
| `(?:wp-login|xmlrpc)\.php` | 22 | 20 | yes | 2848 | 20.2 us |
| `^/api/?(.*)$` | 15 | 8 | yes | 1169 | 5.3 us |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | 34 | 25 | yes | 2748 | 17.2 us |
| `^/[a-z]{1,500}$` | 1005 | 504 | yes | 18783 | 197.3 us |
| `(?:a|b)*a(?:a|b){12}` | 44 | 4099 | yes | 67908 | 1548.0 us |
| `(?:a|b)*a(?:a|b){15}` | 53 | none | no | 1208 | 4870.7 us |
| the eleven shop rules, joined (beyond the rules' own 23855 bytes) | - | 97 in 1 table(s) | - | 3244 | 76.4 us |

| pattern | tied to the start | tied to the end | may begin with `/` | the two ties | may_begin_with, 1 byte | may_begin_with, 64 bytes |
|---|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | yes | yes | yes | 2.4 | 2.0 | 2.5 |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | yes | yes | yes | 2.4 | 2.0 | 2.5 |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | no | yes | yes | 2.4 | 2.0 | 55.2 |
| `(?:wp-login|xmlrpc)\.php` | no | no | yes | 2.4 | 2.0 | 55.2 |
| `^/api/?(.*)$` | yes | yes | yes | 2.4 | 2.0 | 3.0 |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | yes | yes | yes | 2.4 | 2.4 | 2.5 |
| `^/[a-z]{1,500}$` | yes | yes | yes | 2.7 | 2.4 | 55.2 |
| `(?:a|b)*a(?:a|b){12}` | no | no | yes | 2.4 | 2.1 | 9.5 |
| `(?:a|b)*a(?:a|b){15}` | no | no | not known (no table) | 2.4 | 1.6 | 1.6 |
