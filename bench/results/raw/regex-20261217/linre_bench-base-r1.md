| rule and text | matches | linre whether | linre groups | linre set | linre set groups | RE2 whether | RE2 groups | RE2 set | PCRE2 | PCRE2 JIT | std::regex whether | std::regex groups |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| image rule, a product image | yes | 21.1 | 60.7 | - | - | 62.1 | 222.3 (3 a) | - | 91.8 | 18.8 | 570.9 (3 a) | 574.8 (2 a) |
| image rule, a page | no | 3.1 | 4.1 | - | - | 43.8 | 33.0 (3 a) | - | 12.2 | 8.5 | 127.2 (3 a) | 121.8 (2 a) |
| image rule, another ending | no | 3.3 | 4.1 | - | - | 60.9 | 289.4 (3 a) | - | 140.1 | 17.8 | 915.7 (3 a) | 921.1 (2 a) |
| image rule, 2 KB image path | yes | 2149.0 | 2889.1 | - | - | 1863.6 | 9831.0 (3 a) | - | 1201.9 | 401.2 | 50.5 us (3 a) | 50.5 us (2 a) |
| image rule, 2 KB other path | no | 3.1 | 4.1 | - | - | 1858.2 | 12.5 us (3 a) | - | 12.6 us | 391.8 | 74.8 us (3 a) | 70.9 us (2 a) |
| blog rule, a post | yes | 18.2 | 50.8 | - | - | 53.9 | 50.6 | - | 60.6 | 15.3 | 269.2 (3 a) | 253.8 (2 a) |
| blog rule, a page | no | 3.9 | 5.3 | - | - | 4.7 | 4.8 | - | 20.6 | 9.0 | 212.9 (3 a) | 209.6 (2 a) |
| endings, a script | yes | 13.5 | 62.8 | - | - | 44.2 | 48.1 | - | 65.2 | 12.6 | 270.3 (3 a) | 267.9 (2 a) |
| endings, a page | no | 11.3 | 13.1 | - | - | 43.3 | 43.5 | - | 11.8 | 8.1 | 201.2 (3 a) | 197.1 (2 a) |
| anywhere in the path, absent | no | 36.0 | 36.5 | - | - | 79.3 | 79.5 | - | 20.9 | 9.0 | 673.9 (3 a) | 670.3 (2 a) |
| anywhere in the path, present | yes | 10.0 | 37.6 | - | - | 49.4 | 94.5 | - | 37.7 | 10.4 | 151.4 (3 a) | 147.6 (2 a) |
| eleven shop rules, a page | no | 17.4 | 25.4 | 3.5 | 4.4 | 355.1 | 269.0 (24 a) | 52.3 (3 a) | 123.1 | 90.6 | 1473.9 (33 a) | 1437.0 (22 a) |
| eleven shop rules, a product page | no | 22.8 | 31.1 | 3.5 | 4.4 | 354.9 | 272.6 (24 a) | 78.2 (3 a) | 281.6 | 102.7 | 4243.1 (33 a) | 4215.4 (22 a) |
| eleven shop rules, a 1-digit image | yes | 31.9 | 80.0 | 33.5 | 93.5 | 76.4 | 295.5 (3 a) | 96.3 (3 a) | 100.1 | 21.8 | 906.0 (3 a) | 873.7 (2 a) |
| eleven shop rules, a 5-digit image | yes | 65.9 | 106.5 | 34.3 | 110.6 | 254.0 | 556.2 (15 a) | 94.8 (3 a) | 378.4 | 73.6 | 3037.3 (15 a) | 3010.8 (10 a) |
| eleven shop rules, the API | yes | 32.6 | 64.0 | 9.6 | 46.8 | 400.8 | 352.4 (27 a) | 61.2 (3 a) | 158.7 | 98.1 | 2044.8 (33 a) | 2001.1 (22 a) |
| (a|aa)*b, 28 a's | no | 24.3 | 25.7 | - | - | 56.0 | 55.8 | - | 4038.0 | 321.0 | 75.1 ms | 75.1 ms |
| (\w|-)*\.jpg, 2,000 a's | no | 2119.8 | 2120.7 | - | - | 1831.4 | 1834.7 | - | 3837.0 | 400.0 | 124.9 ms | 124.9 ms |
| ^(a+)+$, 24 a's and a ! | no | 13.7 | 16.5 | - | - | 54.6 | 368.2 (3 a) | - | 76.1 ms, gave up | 10.1 ms, gave up | 319.2 ms | 319.2 ms |

| pattern | instructions | match table rows | groups in one pass | bytes held | compiling |
|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 22 | 13 | yes | 1842 | 11.0 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 29 | 19 | yes | 1469 | 8.0 us |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | 33 | 20 | yes | 3065 | 23.6 us |
| `(?:wp-login|xmlrpc)\.php` | 22 | 20 | yes | 2816 | 19.4 us |
| `^/api/?(.*)$` | 15 | 8 | yes | 1137 | 5.2 us |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | 34 | 25 | yes | 2716 | 16.3 us |
| `^/[a-z]{1,500}$` | 1005 | 504 | yes | 18695 | 193.9 us |
| `(?:a|b)*a(?:a|b){12}` | 44 | 4099 | yes | 67364 | 1447.1 us |
| `(?:a|b)*a(?:a|b){15}` | 53 | none | no | 1184 | 4895.0 us |
| the eleven shop rules, joined (beyond the rules' own 23503 bytes) | - | 97 in 1 table(s) | - | 3244 | 77.6 us |
