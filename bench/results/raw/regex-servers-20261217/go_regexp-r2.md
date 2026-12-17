go1.27.4, GOMAXPROCS 1

| rule and text | matches | Go whether | Go groups (FindStringSubmatch) | Go groups, positions (FindStringSubmatchIndex) |
|---|---|---|---|---|
| image rule, a product image | yes | 207.8 | 253.2 (2 a) | 240.5 (1 a) |
| image rule, a page | no | 27.5 | 30.9 | 30.9 |
| image rule, another ending | no | 326.7 | 350.6 | 339.1 |
| image rule, 2 KB image path | yes | 8373.1 | 8405.3 (2 a) | 8360.1 (1 a) |
| image rule, 2 KB other path | no | 15.9 us | 15.9 us | 15.9 us |
| blog rule, a post | yes | 133.2 | 169.8 (2 a) | 154.3 (1 a) |
| blog rule, a page | no | 17.2 | 20.3 | 20.4 |
| endings, a script | yes | 87.4 | 100.5 (1 a) | 101.0 (1 a) |
| endings, a page | no | 17.4 | 19.0 | 19.1 |
| anywhere in the path, absent | no | 619.9 | 624.2 | 619.3 |
| anywhere in the path, present | yes | 118.7 | 130.3 (1 a) | 132.2 (1 a) |
| eleven shop rules, a page | no | 133.2 | 153.6 | 152.1 |
| eleven shop rules, a product page | no | 300.5 | 332.3 | 331.9 |
| eleven shop rules, a 1-digit image | yes | 279.5 | 322.5 (2 a) | 312.1 (1 a) |
| eleven shop rules, a 5-digit image | yes | 541.2 | 661.6 (2 a) | 620.2 (1 a) |
| eleven shop rules, the API | yes | 370.1 | 432.1 (1 a) | 416.9 (1 a) |
| (a\|aa)*b, 28 a's | no | 637.0 | 738.9 | 746.0 |
| (\w\|-)*\.jpg, 2,000 a's | no | 32.2 us | 37.7 us | 37.6 us |
| ^(a+)+$, 24 a's and a ! | no | 411.2 | 507.7 | 506.2 |

| pattern | bytes held | compiling |
|---|---|---|
| `^/(\d)(-[\w-]+)?/.+\.jpg$` | 2192 | 2.3 us |
| `^/blog/(\d{4})/(\d{2})/([^/]+)/?$` | 4720 | 3.0 us |
| `\.(?:css\|js\|png\|jpg\|gif\|svg\|woff2)$` | 1984 | 1.5 us |
| `(?:wp-login\|xmlrpc)\.php` | 1712 | 1.0 us |
| `^/api/?(.*)$` | 1072 | 1.4 us |
| `(?i)^/(?:index\|home\|default)\.(?:php\|html?)$` | 5424 | 4.1 us |
| `^/[a-z]{1,500}$` | 41408 | 52.1 us |
| `(?:a\|b)*a(?:a\|b){12}` | 1264 | 0.9 us |
| `(?:a\|b)*a(?:a\|b){15}` | 1968 | 1.1 us |
| the eleven shop rules, together | 31136 | - |
