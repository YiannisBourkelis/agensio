### Refused paths: TYPO3's 48 patterns

`refuse::match` over the site's `RefuseSet` against the 48 patterns as regular expressions (case ignored). The expressions hold 157 KB compiled; the set is 4 part(s), 1573 rows, 73 KB, built in 11.3 ms.

| path | refused | refuse::match | linre, each in turn | linre, as one set |
|---|---|---|---|---|
| `/` | no | 19.7 | 61.2 | 2.6 |
| `/index.php` | no | 42.4 | 119.1 | 14.5 |
| `/fileadmin/user_upload/images/photo-2026.jpg` | no | 62.9 | 804.8 | 114.3 |
| `/typo3/sysext/core/Resources/Public/Icons/T3Icons/sprites/actions.svg` | no | 152.5 | 1319.2 | 177.8 |
| `/typo3conf/ext/news/Resources/Public/Css/news-basic.css` | no | 125.9 | 1076.5 | 141.3 |
| `/_assets/5e3b2b1a7f1d2c3b4a5d6e7f8091a2b3/JavaScript/main.js` | no | 56.3 | 1073.6 | 152.2 |
| `/typo3conf/ext/news/Resources/Private/Templates/News/List.html` | yes | 121.1 | 1102.0 | 159.3 |
| `/vendor/autoload.php` | yes | 38.9 | 268.3 | 39.5 |
| `/config/system/settings.yaml` | yes | 39.5 | 199.7 | 30.7 |
| `/fileadmin/templates/site/setup/main.txt` | yes | 94.4 | 711.9 | 101.1 |

### Redirects: 30 exact rules and 10 prefix rules

The set of the 40 expressions is 1 part(s), 455 rows, 33 KB, built in 0.4 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 50.7 | 2.1 | 2.9 |
| `/index.php` | no | 5.3 | 50.7 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 17.6 | 56.1 | 3.6 | 4.5 |
| `/news/2026/12/a-new-page.html` | no | 26.7 | 99.4 | 5.1 | 5.9 |
| `/about/old-page-0.html` | yes | 9.5 | 13.8 | 13.3 | 33.5 |
| `/prices/old-page-29.html` | yes | 8.3 | 81.2 | 14.7 | 35.5 |
| `/privacy-archive-9/2019/05/a-post.html` | yes | 9.1 | 126.4 | 25.9 | 66.9 |

### Redirects: 200 exact rules and 20 prefix rules

The set of the 220 expressions is 1 part(s), 1657 rows, 123 KB, built in 1.8 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 252.5 | 2.1 | 2.9 |
| `/index.php` | no | 5.3 | 254.6 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 29.5 | 283.1 | 3.6 | 4.5 |
| `/news/2026/12/a-new-page.html` | no | 39.2 | 492.0 | 5.1 | 5.9 |
| `/about/old-page-0.html` | yes | 17.4 | 13.9 | 13.3 | 33.9 |
| `/prices/old-page-199.html` | yes | 9.0 | 432.8 | 16.1 | 36.6 |
| `/privacy-archive-19/2019/05/a-post.html` | yes | 18.6 | 529.9 | 26.6 | 66.3 |

### Redirects: 900 exact rules and 100 prefix rules

The set of the 1000 expressions is 8 part(s), 7955 rows, 578 KB, built in 19.6 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 11.8 | 1126.7 | 3.5 | 3.9 |
| `/index.php` | no | 5.3 | 1132.4 | 3.5 | 3.9 |
| `/products/blue-shirt` | no | 132.7 | 1356.2 | 4.5 | 5.2 |
| `/news/2026/12/a-new-page.html` | no | 152.9 | 2325.0 | 23.9 | 24.6 |
| `/about/old-page-0.html` | yes | 17.2 | 13.8 | 13.4 | 34.5 |
| `/prices/old-page-899.html` | yes | 9.0 | 1844.4 | 76.9 | 95.7 |
| `/privacy-archive-99/2019/05/a-post.html` | yes | 37.7 | 2451.5 | 67.5 | 94.2 |

### A site without rules

| redirect::match, no rule | refuse::match, no pattern | linre set, no expression |
|---|---|---|
| 1.9 | 2.1 | 1.8 |

