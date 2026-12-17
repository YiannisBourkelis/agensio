go1.27.4, GOMAXPROCS 1

| rule and text | matches | Go whether | Go groups (FindStringSubmatch) | Go groups, positions (FindStringSubmatchIndex) |
|---|---|---|---|---|
| image rule, a product image | yes | 207.9 | 243.6 (2 a) | 237.4 (1 a) |
| image rule, a page | no | 25.4 | 30.6 | 30.0 |
| image rule, another ending | no | 314.4 | 345.6 | 339.7 |
| image rule, 2 KB image path | yes | 8352.1 | 8405.5 (2 a) | 8370.3 (1 a) |
| image rule, 2 KB other path | no | 15.9 us | 15.9 us | 16.0 us |
| blog rule, a post | yes | 132.3 | 172.0 (2 a) | 154.8 (1 a) |
| blog rule, a page | no | 17.2 | 20.2 | 20.5 |
| endings, a script | yes | 90.1 | 104.4 (1 a) | 103.8 (1 a) |
| endings, a page | no | 17.4 | 19.0 | 19.0 |
| anywhere in the path, absent | no | 620.6 | 629.3 | 628.4 |
| anywhere in the path, present | yes | 118.3 | 130.8 (1 a) | 132.0 (1 a) |
| eleven shop rules, a page | no | 133.4 | 163.5 | 152.7 |
| eleven shop rules, a product page | no | 302.4 | 339.3 | 332.0 |
| eleven shop rules, a 1-digit image | yes | 278.5 | 323.5 (2 a) | 310.1 (1 a) |
| eleven shop rules, a 5-digit image | yes | 540.6 | 665.9 (2 a) | 623.7 (1 a) |
| eleven shop rules, the API | yes | 371.0 | 420.1 (1 a) | 417.9 (1 a) |
| (a\|aa)*b, 28 a's | no | 641.1 | 741.6 | 736.1 |
| (\w\|-)*\.jpg, 2,000 a's | no | 31.8 us | 37.7 us | 37.7 us |
| ^(a+)+$, 24 a's and a ! | no | 414.2 | 518.2 | 514.5 |

| pattern | bytes held | compiling |
|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 2192 | 2.2 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 4704 | 3.1 us |
| `\.(?:css\|js\|png\|jpg\|gif\|svg\|woff2)$` | 1984 | 1.6 us |
| `(?:wp-login\|xmlrpc)\.php` | 1712 | 1.0 us |
| `^/api/?(.*)$` | 1072 | 1.4 us |
| `(?i)^/(?:index\|home\|default)\.(?:php\|html?)$` | 5424 | 4.3 us |
| `^/[a-z]{1,500}$` | 41408 | 56.7 us |
| `(?:a\|b)*a(?:a\|b){12}` | 1264 | 0.9 us |
| `(?:a\|b)*a(?:a\|b){15}` | 1968 | 1.1 us |
| the eleven shop rules, together | 31136 | - |
