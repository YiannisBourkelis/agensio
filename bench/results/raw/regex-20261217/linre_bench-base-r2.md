| rule and text | matches | linre whether | linre groups | linre set | linre set groups | RE2 whether | RE2 groups | RE2 set | PCRE2 | PCRE2 JIT | std::regex whether | std::regex groups |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| image rule, a product image | yes | 21.6 | 58.3 | - | - | 64.0 | 226.9 (3 a) | - | 91.8 | 18.7 | 584.0 (3 a) | 543.6 (2 a) |
| image rule, a page | no | 3.2 | 4.1 | - | - | 43.8 | 33.8 (3 a) | - | 12.3 | 8.5 | 126.9 (3 a) | 124.2 (2 a) |
| image rule, another ending | no | 3.3 | 4.1 | - | - | 62.2 | 298.7 (3 a) | - | 138.3 | 17.7 | 896.9 (3 a) | 874.8 (2 a) |
| image rule, 2 KB image path | yes | 2145.1 | 2864.7 | - | - | 1857.1 | 9830.7 (3 a) | - | 1197.5 | 390.9 | 48.8 us (3 a) | 46.7 us (2 a) |
| image rule, 2 KB other path | no | 3.2 | 4.1 | - | - | 1857.5 | 12.5 us (3 a) | - | 12.4 us | 390.1 | 72.7 us (3 a) | 73.6 us (2 a) |
| blog rule, a post | yes | 16.4 | 48.5 | - | - | 56.7 | 46.8 | - | 61.5 | 15.4 | 257.8 (3 a) | 256.6 (2 a) |
| blog rule, a page | no | 3.8 | 4.8 | - | - | 4.7 | 4.8 | - | 21.5 | 8.8 | 212.9 (3 a) | 209.9 (2 a) |
| endings, a script | yes | 14.1 | 58.0 | - | - | 44.2 | 48.2 | - | 66.1 | 12.5 | 268.6 (3 a) | 264.5 (2 a) |
| endings, a page | no | 11.7 | 13.7 | - | - | 43.3 | 43.4 | - | 11.8 | 8.1 | 204.1 (3 a) | 195.6 (2 a) |
| anywhere in the path, absent | no | 36.6 | 37.3 | - | - | 80.9 | 80.9 | - | 21.5 | 9.0 | 695.7 (3 a) | 692.2 (2 a) |
| anywhere in the path, present | yes | 10.4 | 37.8 | - | - | 49.7 | 95.1 | - | 38.2 | 10.4 | 165.9 (3 a) | 160.6 (2 a) |
| eleven shop rules, a page | no | 17.3 | 25.4 | 3.8 | 4.3 | 361.2 | 276.2 (24 a) | 53.2 (3 a) | 131.7 | 90.5 | 1481.2 (33 a) | 1446.0 (22 a) |
| eleven shop rules, a product page | no | 23.2 | 31.0 | 3.5 | 4.3 | 357.0 | 271.4 (24 a) | 76.7 (3 a) | 277.3 | 102.0 | 4277.2 (33 a) | 4228.8 (22 a) |
| eleven shop rules, a 1-digit image | yes | 31.7 | 81.8 | 31.5 | 92.9 | 77.4 | 302.8 (3 a) | 92.6 (3 a) | 99.8 | 21.6 | 944.4 (3 a) | 904.7 (2 a) |
| eleven shop rules, a 5-digit image | yes | 65.6 | 109.8 | 34.2 | 110.6 | 256.4 | 555.4 (15 a) | 100.7 (3 a) | 384.1 | 73.7 | 3087.8 (15 a) | 3040.9 (10 a) |
| eleven shop rules, the API | yes | 32.4 | 64.3 | 10.8 | 50.1 | 402.5 | 354.2 (27 a) | 62.2 (3 a) | 161.5 | 98.0 | 2100.7 (33 a) | 2058.7 (22 a) |
| (a|aa)*b, 28 a's | no | 18.0 | 19.7 | - | - | 56.1 | 55.9 | - | 3867.0 | 290.0 | 75.6 ms | 75.6 ms |
| (\w|-)*\.jpg, 2,000 a's | no | 2117.3 | 2121.3 | - | - | 1838.3 | 1833.0 | - | 3987.0 | 411.0 | 125.5 ms | 125.5 ms |
| ^(a+)+$, 24 a's and a ! | no | 13.7 | 16.5 | - | - | 54.3 | 371.2 (3 a) | - | 71.6 ms, gave up | 10.2 ms, gave up | 328.7 ms | 328.7 ms |

| pattern | instructions | match table rows | groups in one pass | bytes held | compiling |
|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 22 | 13 | yes | 1842 | 11.4 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 29 | 19 | yes | 1469 | 8.3 us |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | 33 | 20 | yes | 3065 | 24.4 us |
| `(?:wp-login|xmlrpc)\.php` | 22 | 20 | yes | 2816 | 19.7 us |
| `^/api/?(.*)$` | 15 | 8 | yes | 1137 | 5.3 us |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | 34 | 25 | yes | 2716 | 16.7 us |
| `^/[a-z]{1,500}$` | 1005 | 504 | yes | 18695 | 203.6 us |
| `(?:a|b)*a(?:a|b){12}` | 44 | 4099 | yes | 67364 | 1468.7 us |
| `(?:a|b)*a(?:a|b){15}` | 53 | none | no | 1184 | 5039.9 us |
| the eleven shop rules, joined (beyond the rules' own 23503 bytes) | - | 97 in 1 table(s) | - | 3244 | 77.3 us |
