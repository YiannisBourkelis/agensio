### Refused paths: TYPO3's 48 patterns

`refuse::match` over the site's `RefuseSet` against the 48 patterns as regular expressions (case ignored). The expressions hold 157 KB compiled; the set is 4 part(s), 1573 rows, 73 KB, built in 11.9 ms.

| path | refused | refuse::match | linre, each in turn | linre, as one set |
|---|---|---|---|---|
| `/` | no | 19.8 | 60.8 | 2.6 |
| `/index.php` | no | 42.5 | 119.8 | 14.4 |
| `/fileadmin/user_upload/images/photo-2026.jpg` | no | 62.7 | 805.5 | 113.2 |
| `/typo3/sysext/core/Resources/Public/Icons/T3Icons/sprites/actions.svg` | no | 142.9 | 1313.3 | 176.3 |
| `/typo3conf/ext/news/Resources/Public/Css/news-basic.css` | no | 120.6 | 1068.1 | 140.1 |
| `/_assets/5e3b2b1a7f1d2c3b4a5d6e7f8091a2b3/JavaScript/main.js` | no | 54.8 | 1066.3 | 151.7 |
| `/typo3conf/ext/news/Resources/Private/Templates/News/List.html` | yes | 112.3 | 1098.1 | 158.5 |
| `/vendor/autoload.php` | yes | 39.0 | 265.9 | 39.5 |
| `/config/system/settings.yaml` | yes | 39.5 | 197.8 | 30.8 |
| `/fileadmin/templates/site/setup/main.txt` | yes | 80.9 | 710.4 | 101.1 |

### Redirects: 30 exact rules and 10 prefix rules

The set of the 40 expressions is 1 part(s), 455 rows, 33 KB, built in 0.4 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 50.7 | 2.1 | 2.9 |
| `/index.php` | no | 5.3 | 50.9 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 17.6 | 57.3 | 3.6 | 4.5 |
| `/news/2026/12/a-new-page.html` | no | 26.6 | 87.7 | 4.8 | 5.7 |
| `/about/old-page-0.html` | yes | 9.4 | 13.8 | 12.7 | 34.7 |
| `/prices/old-page-29.html` | yes | 8.3 | 75.9 | 14.7 | 35.5 |
| `/privacy-archive-9/2019/05/a-post.html` | yes | 9.1 | 120.7 | 25.9 | 65.1 |

### Redirects: 200 exact rules and 20 prefix rules

The set of the 220 expressions is 1 part(s), 1657 rows, 123 KB, built in 1.8 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 4.5 | 257.4 | 2.1 | 2.9 |
| `/index.php` | no | 5.2 | 252.6 | 2.1 | 2.9 |
| `/products/blue-shirt` | no | 29.3 | 281.2 | 3.6 | 4.5 |
| `/news/2026/12/a-new-page.html` | no | 43.8 | 482.6 | 4.8 | 5.7 |
| `/about/old-page-0.html` | yes | 17.4 | 14.5 | 12.7 | 34.7 |
| `/prices/old-page-199.html` | yes | 9.0 | 433.2 | 16.1 | 36.9 |
| `/privacy-archive-19/2019/05/a-post.html` | yes | 18.7 | 529.5 | 26.6 | 66.1 |

### Redirects: 900 exact rules and 100 prefix rules

The set of the 1000 expressions is 8 part(s), 7955 rows, 578 KB, built in 19.3 ms.

| path | redirected | redirect::match | linre, each in turn | linre set, which rule | linre set, with the rest of the path |
|---|---|---|---|---|---|
| `/` | no | 11.8 | 1127.9 | 3.5 | 3.9 |
| `/index.php` | no | 5.3 | 1132.8 | 3.5 | 3.9 |
| `/products/blue-shirt` | no | 140.1 | 1359.3 | 4.5 | 5.2 |
| `/news/2026/12/a-new-page.html` | no | 149.8 | 2340.9 | 23.8 | 24.4 |
| `/about/old-page-0.html` | yes | 17.1 | 14.4 | 12.7 | 33.5 |
| `/prices/old-page-899.html` | yes | 9.7 | 1838.3 | 76.4 | 96.2 |
| `/privacy-archive-99/2019/05/a-post.html` | yes | 36.9 | 2445.8 | 67.5 | 94.0 |

### A site without rules

| redirect::match, no rule | refuse::match, no pattern | linre set, no expression |
|---|---|---|
| 2.0 | 2.1 | 1.8 |

