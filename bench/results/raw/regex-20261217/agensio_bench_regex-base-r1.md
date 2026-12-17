### Refused paths: TYPO3's 48 patterns

`refuse::match` over the site's `RefuseSet` against the 48 patterns as regular expressions (case ignored). The expressions hold 156 KB compiled; the set is 4 part(s), 1573 rows, 73 KB, built in 11.6 ms.

| path | refused | refuse::match | linre, each in turn | linre, as one set |
|---|---|---|---|---|
| `/` | no | 19.7 | 56.3 | 2.4 |
| `/index.php` | no | 49.3 | 120.3 | 14.1 |
| `/fileadmin/user_upload/images/photo-2026.jpg` | no | 62.7 | 809.8 | 111.2 |
| `/typo3/sysext/core/Resources/Public/Icons/T3Icons/sprites/actions.svg` | no | 139.9 | 1324.1 | 178.0 |
| `/typo3conf/ext/news/Resources/Public/Css/news-basic.css` | no | 121.7 | 1075.9 | 138.8 |
| `/_assets/5e3b2b1a7f1d2c3b4a5d6e7f8091a2b3/JavaScript/main.js` | no | 55.0 | 1070.8 | 152.1 |
| `/typo3conf/ext/news/Resources/Private/Templates/News/List.html` | yes | 111.6 | 1106.4 | 157.9 |
| `/vendor/autoload.php` | yes | 39.1 | 267.2 | 39.4 |
| `/config/system/settings.yaml` | yes | 39.7 | 197.6 | 30.5 |
| `/fileadmin/templates/site/setup/main.txt` | yes | 81.2 | 713.4 | 101.2 |

### Redirects: 30 exact rules and 10 prefix rules

The set of the 40 expressions is 1 part(s), 455 rows, 33 KB, built in 0.4 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 47.3 | 2.1 | 2.9 |
| `/index.php` | no | 5.3 | 47.3 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 17.6 | 54.6 | 3.6 | 4.3 |
| `/news/2026/12/a-new-page.html` | no | 26.7 | 91.3 | 4.8 | 5.6 |
| `/about/old-page-0.html` | yes | 9.4 | 13.7 | 12.8 | 33.5 |
| `/prices/old-page-29.html` | yes | 8.2 | 71.1 | 15.4 | 36.1 |
| `/privacy-archive-9/2019/05/a-post.html` | yes | 9.1 | 125.7 | 25.8 | 65.2 |

### Redirects: 200 exact rules and 20 prefix rules

The set of the 220 expressions is 1 part(s), 1657 rows, 123 KB, built in 1.8 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 235.4 | 2.1 | 2.9 |
| `/index.php` | no | 5.2 | 235.6 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 29.7 | 269.4 | 3.6 | 4.3 |
| `/news/2026/12/a-new-page.html` | no | 39.3 | 489.5 | 4.8 | 5.6 |
| `/about/old-page-0.html` | yes | 17.3 | 13.7 | 12.8 | 33.5 |
| `/prices/old-page-199.html` | yes | 9.0 | 423.4 | 16.5 | 37.7 |
| `/privacy-archive-19/2019/05/a-post.html` | yes | 18.6 | 531.2 | 26.6 | 66.2 |

### Redirects: 900 exact rules and 100 prefix rules

The set of the 1000 expressions is 8 part(s), 7955 rows, 578 KB, built in 19.4 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 11.8 | 1085.0 | 3.0 | 3.8 |
| `/index.php` | no | 5.3 | 1085.3 | 3.2 | 3.8 |
| `/products/blue-shirt` | no | 132.0 | 1317.3 | 4.3 | 5.2 |
| `/news/2026/12/a-new-page.html` | no | 132.7 | 2304.4 | 23.1 | 23.6 |
| `/about/old-page-0.html` | yes | 17.2 | 13.7 | 12.8 | 33.5 |
| `/prices/old-page-899.html` | yes | 9.0 | 1810.6 | 76.3 | 94.9 |
| `/privacy-archive-99/2019/05/a-post.html` | yes | 36.9 | 2456.5 | 67.7 | 93.2 |

### A site without rules

| redirect::match, no rule | refuse::match, no pattern | linre set, no expression |
|---|---|---|
| 2.0 | 2.1 | 1.8 |

