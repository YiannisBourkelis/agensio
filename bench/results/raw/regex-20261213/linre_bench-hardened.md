| rule and text | matches | linre whether | linre groups | linre set | linre set groups | RE2 whether | RE2 groups | RE2 set | PCRE2 | PCRE2 JIT | std::regex whether | std::regex groups |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| image rule, a product image | yes | 21.0 | 58.2 | - | - | 62.0 | 222.9 (3 a) | - | 91.2 | 18.8 | 561.5 (3 a) | 566.5 (2 a) |
| image rule, a page | no | 3.1 | 4.1 | - | - | 44.3 | 33.1 (3 a) | - | 12.2 | 8.5 | 133.4 (3 a) | 122.4 (2 a) |
| image rule, another ending | no | 3.1 | 4.1 | - | - | 60.8 | 303.8 (3 a) | - | 136.1 | 17.8 | 923.6 (3 a) | 924.4 (2 a) |
| image rule, 2 KB image path | yes | 2153.3 | 2964.0 | - | - | 1861.7 | 9876.0 (3 a) | - | 1198.9 | 401.3 | 49.5 us (3 a) | 51.0 us (2 a) |
| image rule, 2 KB other path | no | 3.3 | 4.1 | - | - | 1867.6 | 12.5 us (3 a) | - | 12.6 us | 397.3 | 77.0 us (3 a) | 74.2 us (2 a) |
| blog rule, a post | yes | 15.8 | 49.7 | - | - | 52.6 | 48.5 | - | 61.3 | 15.4 | 296.1 (3 a) | 293.6 (2 a) |
| blog rule, a page | no | 3.9 | 4.9 | - | - | 4.7 | 5.0 | - | 21.3 | 8.9 | 216.7 (3 a) | 209.8 (2 a) |
| endings, a script | yes | 13.5 | 64.1 | - | - | 44.3 | 48.4 | - | 65.5 | 12.6 | 282.2 (3 a) | 278.1 (2 a) |
| endings, a page | no | 11.4 | 13.4 | - | - | 43.3 | 43.6 | - | 11.9 | 8.1 | 200.8 (3 a) | 200.0 (2 a) |
| anywhere in the path, absent | no | 36.1 | 36.6 | - | - | 79.7 | 81.0 | - | 20.9 | 9.1 | 679.8 (3 a) | 719.8 (2 a) |
| anywhere in the path, present | yes | 10.0 | 37.5 | - | - | 49.4 | 95.2 | - | 37.6 | 10.5 | 157.4 (3 a) | 163.3 (2 a) |
| eleven shop rules, a page | no | 17.7 | 25.4 | 3.6 | 4.4 | 358.4 | 272.5 (24 a) | 53.4 (3 a) | 132.9 | 90.8 | 1550.9 (33 a) | 1491.7 (22 a) |
| eleven shop rules, a product page | no | 23.2 | 31.2 | 3.5 | 4.3 | 358.2 | 279.1 (24 a) | 78.9 (3 a) | 287.7 | 102.8 | 4376.6 (33 a) | 4241.3 (22 a) |
| eleven shop rules, a 1-digit image | yes | 31.9 | 84.3 | 31.7 | 93.4 | 77.8 | 298.5 (3 a) | 97.7 (3 a) | 100.4 | 21.8 | 909.2 (3 a) | 876.8 (2 a) |
| eleven shop rules, a 5-digit image | yes | 66.3 | 109.8 | 34.3 | 111.5 | 256.6 | 574.4 (15 a) | 101.7 (3 a) | 377.1 | 73.8 | 3115.4 (15 a) | 3110.7 (10 a) |
| eleven shop rules, the API | yes | 32.5 | 63.5 | 9.6 | 50.2 | 403.0 | 360.3 (27 a) | 63.1 (3 a) | 162.0 | 98.4 | 2180.8 (33 a) | 2147.3 (22 a) |
| (a|aa)*b, 28 a's | no | 18.1 | 19.7 | - | - | 56.2 | 56.1 | - | 3817.0 | 281.0 | 75.8 ms | 75.8 ms |
| (\w|-)*\.jpg, 2,000 a's | no | 2127.5 | 2129.3 | - | - | 1840.5 | 1845.3 | - | 3657.0 | 340.0 | 129.7 ms | 129.7 ms |
| ^(a+)+$, 24 a's and a ! | no | 13.8 | 16.6 | - | - | 53.0 | 392.4 (3 a) | - | 70.3 ms, gave up | 10.3 ms, gave up | 339.0 ms | 339.0 ms |

| pattern | instructions | match table rows | groups in one pass | bytes held | compiling |
|---|---|---|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 22 | 13 | yes | 1842 | 11.0 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 29 | 19 | yes | 1469 | 7.8 us |
| `\.(?:css|js|png|jpg|gif|svg|woff2)$` | 33 | 20 | yes | 3065 | 24.4 us |
| `(?:wp-login|xmlrpc)\.php` | 22 | 20 | yes | 2816 | 19.7 us |
| `^/api/?(.*)$` | 15 | 8 | yes | 1137 | 5.3 us |
| `(?i)^/(?:index|home|default)\.(?:php|html?)$` | 34 | 25 | yes | 2716 | 16.1 us |
| `^/[a-z]{1,500}$` | 1005 | 504 | yes | 18695 | 186.3 us |
| `(?:a|b)*a(?:a|b){12}` | 44 | 4099 | yes | 67364 | 1471.2 us |
| `(?:a|b)*a(?:a|b){15}` | 53 | none | no | 1184 | 5050.7 us |
| the eleven shop rules, joined (beyond the rules' own 23503 bytes) | - | 97 in 1 table(s) | - | 3244 | 76.3 us |
