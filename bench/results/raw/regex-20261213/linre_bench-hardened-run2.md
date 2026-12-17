| rule and text | matches | linre whether | linre groups | linre set | linre set groups | RE2 whether | RE2 groups | RE2 set | PCRE2 | PCRE2 JIT | std::regex whether | std::regex groups |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| image rule, a product image | yes | 21.1 | 58.3 | - | - | 62.0 | 227.9 (3 a) | - | 91.6 | 19.0 | 586.3 (3 a) | 584.2 (2 a) |
| image rule, a page | no | 3.3 | 4.1 | - | - | 43.9 | 35.2 (3 a) | - | 12.4 | 8.5 | 128.8 (3 a) | 123.2 (2 a) |
| image rule, another ending | no | 3.3 | 4.1 | - | - | 60.7 | 310.3 (3 a) | - | 136.7 | 17.8 | 924.1 (3 a) | 931.3 (2 a) |
| image rule, 2 KB image path | yes | 2168.1 | 2968.4 | - | - | 1863.6 | 9886.7 (3 a) | - | 1197.2 | 401.2 | 46.0 us (3 a) | 46.4 us (2 a) |
| image rule, 2 KB other path | no | 3.2 | 4.1 | - | - | 1862.8 | 13.2 us (3 a) | - | 12.5 us | 395.4 | 74.2 us (3 a) | 74.5 us (2 a) |
| blog rule, a post | yes | 15.8 | 50.6 | - | - | 52.8 | 52.8 | - | 60.7 | 15.4 | 281.4 (3 a) | 268.5 (2 a) |
| blog rule, a page | no | 3.8 | 4.8 | - | - | 4.8 | 8.5 | - | 31.8 | 13.0 | 292.6 (3 a) | 283.8 (2 a) |
| endings, a script | yes | 13.5 | 58.8 | - | - | 44.3 | 48.3 | - | 65.2 | 12.6 | 289.7 (3 a) | 278.5 (2 a) |
| endings, a page | no | 11.3 | 13.4 | - | - | 43.3 | 43.5 | - | 11.9 | 8.1 | 203.9 (3 a) | 198.5 (2 a) |
| anywhere in the path, absent | no | 36.1 | 36.6 | - | - | 79.6 | 79.6 | - | 20.9 | 9.0 | 688.1 (3 a) | 706.9 (2 a) |
| anywhere in the path, present | yes | 10.0 | 38.1 | - | - | 48.1 | 94.9 | - | 38.1 | 10.3 | 158.8 (3 a) | 158.8 (2 a) |
| eleven shop rules, a page | no | 17.7 | 25.6 | 3.6 | 4.5 | 361.8 | 279.1 (24 a) | 52.7 (3 a) | 126.0 | 90.6 | 1550.9 (33 a) | 1486.4 (22 a) |
| eleven shop rules, a product page | no | 22.8 | 31.2 | 3.5 | 4.3 | 355.9 | 279.8 (24 a) | 77.0 (3 a) | 285.2 | 103.5 | 4397.3 (33 a) | 4247.9 (22 a) |
| eleven shop rules, a 1-digit image | yes | 31.8 | 80.8 | 31.7 | 93.4 | 76.3 | 306.1 (3 a) | 95.8 (3 a) | 99.1 | 21.8 | 943.7 (3 a) | 857.1 (2 a) |
| eleven shop rules, a 5-digit image | yes | 65.7 | 106.9 | 34.3 | 111.7 | 255.2 | 561.7 (15 a) | 98.7 (3 a) | 377.1 | 73.4 | 3067.6 (15 a) | 3063.9 (10 a) |
| eleven shop rules, the API | yes | 34.6 | 64.3 | 9.7 | 51.3 | 399.5 | 357.9 (27 a) | 62.8 (3 a) | 162.8 | 98.3 | 2101.3 (33 a) | 2086.4 (22 a) |
| (a|aa)*b, 28 a's | no | 18.0 | 25.7 | - | - | 56.2 | 56.1 | - | 4077.0 | 331.0 | 74.3 ms | 74.3 ms |
| (\w|-)*\.jpg, 2,000 a's | no | 2129.1 | 2126.6 | - | - | 1842.5 | 1842.6 | - | 3487.0 | 491.0 | 126.7 ms | 126.7 ms |
| ^(a+)+$, 24 a's and a ! | no | 13.9 | 16.8 | - | - | 53.1 | 377.6 (3 a) | - | 70.8 ms, gave up | 11.3 ms, gave up | 336.7 ms | 336.7 ms |

| pattern | instructions | match table rows | groups in one pass | bytes held | compiling |
|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 22 | 13 | yes | 1842 | 11.7 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 29 | 19 | yes | 1469 | 8.7 us |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | 33 | 20 | yes | 3065 | 23.6 us |
| `(?:wp-login|xmlrpc)\.php` | 22 | 20 | yes | 2816 | 19.3 us |
| `^/api/?(.*)$` | 15 | 8 | yes | 1137 | 5.2 us |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | 34 | 25 | yes | 2716 | 16.7 us |
| `^/[a-z]{1,500}$` | 1005 | 504 | yes | 18695 | 194.7 us |
| `(?:a|b)*a(?:a|b){12}` | 44 | 4099 | yes | 67364 | 1471.5 us |
| `(?:a|b)*a(?:a|b){15}` | 53 | none | no | 1184 | 5102.9 us |
| the eleven shop rules, joined (beyond the rules' own 23503 bytes) | - | 97 in 1 table(s) | - | 3244 | 76.0 us |
