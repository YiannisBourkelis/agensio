| rule and text | matches | linre whether | linre groups | linre set | linre set groups | RE2 whether | RE2 groups | RE2 set | PCRE2 | PCRE2 JIT | std::regex whether | std::regex groups |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| image rule, a product image | yes | 28.2 | 60.1 | - | - | 61.9 | 229.7 (3 a) | - | 91.5 | 18.8 | 446.6 (3 a) | 441.8 (2 a) |
| image rule, a page | no | 3.0 | 3.8 | - | - | 43.9 | 33.0 (3 a) | - | 12.5 | 8.7 | 107.6 (3 a) | 103.6 (2 a) |
| image rule, another ending | no | 3.0 | 3.8 | - | - | 60.6 | 303.8 (3 a) | - | 136.4 | 18.2 | 718.3 (3 a) | 710.7 (2 a) |
| image rule, 2 KB image path | yes | 2173.7 | 2962.1 | - | - | 1867.6 | 9888.3 (3 a) | - | 1203.0 | 400.5 | 41.9 us (3 a) | 40.4 us (2 a) |
| image rule, 2 KB other path | no | 3.0 | 3.8 | - | - | 1869.0 | 12.8 us (3 a) | - | 12.5 us | 396.1 | 58.2 us (3 a) | 58.6 us (2 a) |
| blog rule, a post | yes | 15.4 | 48.3 | - | - | 52.6 | 47.0 | - | 61.1 | 15.5 | 191.1 (3 a) | 186.7 (2 a) |
| blog rule, a page | no | 3.7 | 4.7 | - | - | 4.9 | 4.9 | - | 21.5 | 8.9 | 209.3 (3 a) | 202.3 (2 a) |
| endings, a script | yes | 13.3 | 60.6 | - | - | 44.3 | 48.4 | - | 65.9 | 12.6 | 224.5 (3 a) | 221.7 (2 a) |
| endings, a page | no | 12.2 | 13.8 | - | - | 43.4 | 43.6 | - | 12.2 | 8.6 | 172.7 (3 a) | 168.1 (2 a) |
| anywhere in the path, absent | no | 36.0 | 36.5 | - | - | 79.6 | 79.6 | - | 21.5 | 9.2 | 556.4 (3 a) | 548.1 (2 a) |
| anywhere in the path, present | yes | 10.9 | 41.8 | - | - | 48.2 | 95.0 | - | 38.4 | 10.4 | 116.7 (3 a) | 115.2 (2 a) |
| eleven shop rules, a page | no | 17.4 | 23.5 | 3.6 | 4.2 | 361.3 | 277.2 (24 a) | 57.5 (3 a) | 123.3 | 91.1 | 1310.6 (33 a) | 1249.4 (22 a) |
| eleven shop rules, a product page | no | 20.8 | 28.2 | 3.6 | 4.2 | 356.6 | 280.4 (24 a) | 81.7 (3 a) | 277.8 | 102.6 | 3735.9 (33 a) | 3671.9 (22 a) |
| eleven shop rules, a 1-digit image | yes | 43.2 | 84.1 | 31.7 | 91.1 | 76.4 | 310.6 (3 a) | 103.1 (3 a) | 100.1 | 21.9 | 732.3 (3 a) | 756.9 (2 a) |
| eleven shop rules, a 5-digit image | yes | 66.4 | 108.4 | 34.2 | 109.8 | 255.3 | 562.1 (15 a) | 101.6 (3 a) | 381.0 | 74.7 | 2592.8 (15 a) | 2560.0 (10 a) |
| eleven shop rules, the API | yes | 30.0 | 63.4 | 9.6 | 47.6 | 400.2 | 354.9 (27 a) | 70.8 (3 a) | 163.0 | 98.2 | 1784.6 (33 a) | 1731.2 (22 a) |
| (a|aa)*b, 28 a's | no | 17.4 | 19.8 | - | - | 57.3 | 56.0 | - | 4248.0 | 431.0 | 50.7 ms | 50.7 ms |
| (\w|-)*\.jpg, 2,000 a's | no | 2125.8 | 2129.9 | - | - | 1836.0 | 1846.0 | - | 3467.0 | 371.0 | 100.3 ms | 100.3 ms |
| ^(a+)+$, 24 a's and a ! | no | 14.1 | 17.1 | - | - | 53.0 | 377.4 (3 a) | - | 71.3 ms, gave up | 10.6 ms, gave up | 227.2 ms | 227.2 ms |

| pattern | instructions | match table rows | groups in one pass | bytes held | compiling |
|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 22 | 13 | yes | 1842 | 10.8 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 29 | 19 | yes | 1469 | 8.2 us |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | 33 | 20 | yes | 3065 | 24.3 us |
| `(?:wp-login|xmlrpc)\.php` | 22 | 20 | yes | 2816 | 19.5 us |
| `^/api/?(.*)$` | 15 | 8 | yes | 1137 | 5.3 us |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | 34 | 25 | yes | 2716 | 16.4 us |
| `^/[a-z]{1,500}$` | 1005 | 504 | yes | 18695 | 201.0 us |
| `(?:a|b)*a(?:a|b){12}` | 44 | 4099 | yes | 67364 | 1322.3 us |
| `(?:a|b)*a(?:a|b){15}` | 53 | none | no | 1184 | 4569.3 us |
| the eleven shop rules, joined (beyond the rules' own 23503 bytes) | - | 97 in 1 table(s) | - | 3244 | 74.1 us |
