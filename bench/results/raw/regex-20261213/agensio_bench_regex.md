### Refused paths: TYPO3's 48 patterns

`refuse::match` over the site's `RefuseSet` against the 48 patterns as regular expressions (case ignored). The expressions hold 156 KB compiled; the set is 4 part(s), 1573 rows, 73 KB, built in 15.6 ms.

| path | refused | refuse::match | linre, each in turn | linre, as one set |
|---|---|---|---|---|
| `/` | no | 21.1 | 78.9 | 4.3 |
| `/index.php` | no | 54.1 | 166.3 | 19.9 |
| `/fileadmin/user_upload/images/photo-2026.jpg` | no | 88.9 | 1192.7 | 166.1 |
| `/typo3/sysext/core/Resources/Public/Icons/T3Icons/sprites/actions.svg` | no | 224.3 | 2118.2 | 279.5 |
| `/typo3conf/ext/news/Resources/Public/Css/news-basic.css` | no | 197.3 | 1753.1 | 213.9 |
| `/_assets/5e3b2b1a7f1d2c3b4a5d6e7f8091a2b3/JavaScript/main.js` | no | 82.3 | 1075.1 | 153.1 |
| `/typo3conf/ext/news/Resources/Private/Templates/News/List.html` | yes | 125.8 | 1108.6 | 158.8 |
| `/vendor/autoload.php` | yes | 46.5 | 269.9 | 40.2 |
| `/config/system/settings.yaml` | yes | 40.0 | 199.5 | 30.7 |
| `/fileadmin/templates/site/setup/main.txt` | yes | 82.6 | 716.8 | 101.6 |

### Redirects: 30 exact rules and 10 prefix rules

The set of the 40 expressions is 1 part(s), 455 rows, 33 KB, built in 0.4 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 47.6 | 2.1 | 2.9 |
| `/index.php` | no | 5.3 | 47.5 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 17.8 | 55.4 | 3.6 | 4.4 |
| `/news/2026/12/a-new-page.html` | no | 26.9 | 100.0 | 4.8 | 5.7 |
| `/about/old-page-0.html` | yes | 10.0 | 14.6 | 13.2 | 33.7 |
| `/prices/old-page-29.html` | yes | 8.3 | 81.6 | 15.1 | 35.7 |
| `/privacy-archive-9/2019/05/a-post.html` | yes | 9.2 | 126.7 | 26.0 | 65.7 |

### Redirects: 200 exact rules and 20 prefix rules

The set of the 220 expressions is 1 part(s), 1657 rows, 123 KB, built in 1.8 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 241.7 | 2.1 | 2.9 |
| `/index.php` | no | 5.3 | 241.6 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 30.0 | 277.5 | 3.6 | 4.4 |
| `/news/2026/12/a-new-page.html` | no | 39.4 | 562.3 | 4.9 | 5.7 |
| `/about/old-page-0.html` | yes | 17.4 | 13.7 | 13.5 | 33.6 |
| `/prices/old-page-199.html` | yes | 9.0 | 439.9 | 16.0 | 36.7 |
| `/privacy-archive-19/2019/05/a-post.html` | yes | 19.8 | 590.8 | 26.8 | 67.7 |

### Redirects: 900 exact rules and 100 prefix rules

The set of the 1000 expressions is 8 part(s), 7955 rows, 578 KB, built in 19.6 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 11.8 | 1133.2 | 3.2 | 3.9 |
| `/index.php` | no | 5.3 | 1094.9 | 3.2 | 3.9 |
| `/products/blue-shirt` | no | 140.2 | 1331.1 | 4.8 | 5.7 |
| `/news/2026/12/a-new-page.html` | no | 141.9 | 2457.9 | 23.4 | 24.2 |
| `/about/old-page-0.html` | yes | 17.3 | 13.7 | 13.6 | 33.7 |
| `/prices/old-page-899.html` | yes | 9.1 | 1826.5 | 76.7 | 96.9 |
| `/privacy-archive-99/2019/05/a-post.html` | yes | 37.2 | 2613.6 | 68.0 | 96.3 |

### A site without rules

| redirect::match, no rule | refuse::match, no pattern | linre set, no expression |
|---|---|---|
| 2.0 | 2.1 | 1.9 |

