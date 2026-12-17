### Refused paths: TYPO3's 48 patterns

`refuse::match` over the site's `RefuseSet` against the 48 patterns as regular expressions (case ignored). The expressions hold 156 KB compiled; the set is 4 part(s), 1573 rows, 73 KB, built in 11.6 ms.

| path | refused | refuse::match | linre, each in turn | linre, as one set |
|---|---|---|---|---|
| `/` | no | 18.2 | 56.2 | 2.4 |
| `/index.php` | no | 40.5 | 118.5 | 14.1 |
| `/fileadmin/user_upload/images/photo-2026.jpg` | no | 59.1 | 808.8 | 111.6 |
| `/typo3/sysext/core/Resources/Public/Icons/T3Icons/sprites/actions.svg` | no | 139.6 | 1320.9 | 176.4 |
| `/typo3conf/ext/news/Resources/Public/Css/news-basic.css` | no | 129.7 | 1070.4 | 138.8 |
| `/_assets/5e3b2b1a7f1d2c3b4a5d6e7f8091a2b3/JavaScript/main.js` | no | 51.1 | 1070.7 | 152.0 |
| `/typo3conf/ext/news/Resources/Private/Templates/News/List.html` | yes | 110.4 | 1103.2 | 157.8 |
| `/vendor/autoload.php` | yes | 37.1 | 268.4 | 39.5 |
| `/config/system/settings.yaml` | yes | 37.0 | 199.8 | 30.5 |
| `/fileadmin/templates/site/setup/main.txt` | yes | 77.9 | 720.2 | 101.2 |

### Redirects: 30 exact rules and 10 prefix rules

The set of the 40 expressions is 1 part(s), 455 rows, 33 KB, built in 0.4 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 48.6 | 2.1 | 2.9 |
| `/index.php` | no | 5.3 | 48.7 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 17.6 | 56.5 | 3.6 | 4.5 |
| `/news/2026/12/a-new-page.html` | no | 26.7 | 91.9 | 5.1 | 5.9 |
| `/about/old-page-0.html` | yes | 9.5 | 14.9 | 13.5 | 34.6 |
| `/prices/old-page-29.html` | yes | 8.2 | 72.5 | 15.3 | 36.7 |
| `/privacy-archive-9/2019/05/a-post.html` | yes | 9.1 | 131.8 | 26.5 | 66.4 |

### Redirects: 200 exact rules and 20 prefix rules

The set of the 220 expressions is 1 part(s), 1657 rows, 123 KB, built in 1.8 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 248.7 | 2.1 | 2.9 |
| `/index.php` | no | 5.3 | 244.4 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 35.6 | 276.3 | 3.6 | 4.4 |
| `/news/2026/12/a-new-page.html` | no | 47.1 | 490.7 | 4.8 | 5.6 |
| `/about/old-page-0.html` | yes | 17.3 | 13.7 | 12.8 | 34.3 |
| `/prices/old-page-199.html` | yes | 9.0 | 440.1 | 15.9 | 36.6 |
| `/privacy-archive-19/2019/05/a-post.html` | yes | 18.6 | 558.0 | 26.7 | 66.2 |

### Redirects: 900 exact rules and 100 prefix rules

The set of the 1000 expressions is 8 part(s), 7955 rows, 578 KB, built in 19.6 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 11.7 | 1122.3 | 3.1 | 3.9 |
| `/index.php` | no | 5.3 | 1126.2 | 3.0 | 3.8 |
| `/products/blue-shirt` | no | 132.2 | 1355.0 | 4.3 | 5.6 |
| `/news/2026/12/a-new-page.html` | no | 153.9 | 2454.6 | 23.1 | 24.3 |
| `/about/old-page-0.html` | yes | 17.3 | 13.6 | 12.9 | 33.4 |
| `/prices/old-page-899.html` | yes | 9.0 | 1854.8 | 76.3 | 94.8 |
| `/privacy-archive-99/2019/05/a-post.html` | yes | 37.2 | 2492.4 | 67.5 | 93.1 |

### A site without rules

| redirect::match, no rule | refuse::match, no pattern | linre set, no expression |
|---|---|---|
| 1.9 | 2.1 | 1.8 |

