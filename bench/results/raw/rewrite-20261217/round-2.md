<!-- round 2, 2026-12-17T03:04:28Z, pinned to cpu 10, load average 13.24 12.97 8.73 -->
### Rewrite rules: a site without any

| `rewrite::apply` on an empty set | the test a caller makes first (`RuleSet::empty`) |
|---|---|
| 2.7 | 1.5 |

### Rewrite rules: PrestaShop's ten (design section 10)

Eight image rules, the category images and the webservice, every rule placing groups: the set finds the rule and its groups in one call. `rewrite::apply` is that call and then the writer.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/` | `-` | 2.2 | 3.0 | 8.3 |
| `/index.php?controller=cart` | `-` | 3.8 | 4.7 | 10.1 |
| `/men/1-hummingbird-printed-t-shirt.html` | `-` | 4.1 | 4.7 | 9.6 |
| `/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 33.6 | 34.1 | 39.9 |
| `/12345678-large_default/hummingbird-printed-t-shirt.gif` | `-` | 38.5 | 38.8 | 47.9 |
| `/c/3-category_default/clothes.css` | `-` | 23.5 | 24.0 | 28.8 |
| `/apiculture` | `-` | 7.4 | 8.0 | 13.9 |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 33.3 | 106.3 | 135.1 |
| `/21-medium_default/brown-bear-cushion.webp` | `/img/p/2/1/21-medium_default.webp` | 29.9 | 104.1 | 135.1 |
| `/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 39.4 | 145.4 | 215.1 |
| `/c/3-category_default/clothes.jpg` | `/img/c/3-category_default.jpg` | 23.3 | 80.9 | 100.8 |
| `/api` | `/webservice/dispatcher.php?url=` | 4.1 | 23.7 | 32.8 |
| `/api/products/12?display=full` | `/webservice/dispatcher.php?url=products/12&display=full` | 10.1 | 46.0 | 64.6 |
| `/api/a&admin=1` | `/webservice/dispatcher.php?url=a%26admin%3D1` | 9.0 | 43.2 | 73.2 |

### Rewrite rules: the other applications of section 10

Magento (one rule of each kind), WordPress multisite (`no_file` rules), DokuWiki (exact rules, groups in a query, the reader behind everything), files that moved (a prefix, no pattern), and an exception before a catch-all, where the set says which rule and only a rule that places a group asks for its groups.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/static/version1702/frontend/Magento/luma/en_US/css/styles-m.css` | `/static/frontend/Magento/luma/en_US/css/styles-m.css` | 47.2 | 109.0 | 153.6 |
| `/static/frontend/Magento/luma/en_US/css/styles-m.css` | `/static.php?resource=frontend/Magento/luma/en_US/css/styles-m.css` | 37.8 | 95.8 | 119.8 |
| `/media/catalog/product/a/b/shirt.jpg` | `-` | 5.4 | 6.6 | 12.3 |
| `/shop2/wp-admin/post.php?post=7&action=edit` | `/wp-admin/post.php?post=7&action=edit` | 15.6 | 60.8 | 75.7 |
| `/shop2/wp-login.php` | `/wp-login.php` | 11.7 | 53.4 | 63.3 |
| `/shop2/hello-world/` | `-` | 11.4 | 13.2 | 19.0 |
| `/shop2/hello-world/` | `-` | 6.8 | 8.1 | 13.2 |
| `/` | `/doku.php` | 2.2 | 3.0 | 13.8 |
| `/_export/pdf/docs/start` | `/doku.php?do=export_pdf&id=docs/start` | 14.6 | 57.9 | 79.5 |
| `/docs/start?do=edit` | `-` | 3.9 | 4.7 | 16.5 |
| `/docs/start?do=edit` | `/doku.php?id=docs/start&do=edit` | 8.8 | 35.5 | 50.6 |
| `/downloads/2024/report.pdf?v=2` | `/archive/2024/report.pdf?v=2` | no pattern | no pattern | 17.1 |
| `/products/blue-shirt` | `-` | no pattern | no pattern | 3.8 |
| `/api/products/12?display=full` | `=` | 10.6 | 58.9 | 21.9 |
| `/about/team` | `/pages/about/team` | 7.9 | 37.8 | 68.4 |

### Rewrite rules: the most patterns 256 KB holds (40: PrestaShop's ten under 4 first segments)

The bound on what a site's compiled patterns hold is reached before the bound on their number.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 3.8 | 4.7 | 9.5 |
| `/shop3/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 40.4 | 40.2 | 48.0 |
| `/shop0/2-home_default/hummingbird-printed-t-shirt.jpg` | `/shop0/img/p/2/2-home_default.jpg` | 37.3 | 115.2 | 140.4 |
| `/shop3/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/shop3/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 43.2 | 156.9 | 219.9 |
| `/shop3/api/products/12?display=full` | `/shop3/webservice/dispatcher.php?url=products/12&display=full` | 13.4 | 52.9 | 71.0 |

### Rewrite rules: every limit at once (64 patterns, 500 exact rules, 500 prefix rules)

A path no rule takes is asked of all three: the exact rules by hash, the patterns as one set, the prefixes behind the first-byte test.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 2.2 | 3.0 | 20.5 |
| `/moved-9999/2019/05/a-post.html` | `-` | 3.8 | 4.6 | 779.0 |
| `/section-64/2026/a-new-page.html` | `-` | 7.3 | 7.9 | 16.0 |
| `/section-0/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 22.1 | 65.3 | 86.9 |
| `/section-63/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 22.7 | 77.3 | 85.4 |
| `/old/page-998.html` | `/new/page-998` | 3.8 | 4.7 | 14.5 |
| `/moved-999/2019/05/a-post.html?v=2` | `/archive/999/2019/05/a-post.html?v=2` | 3.8 | 4.6 | 668.3 |

### Rewrite rules: building a site's set, and what it holds

`rewrite::build` compiles every rule and joins each kind's patterns. "linre's count" is the patterns and their joint tables as the library counts them (the figure the 256 KB bound is held to); "allocated" is every byte the allocator holds for the built set, its rules' texts and indexes included; the scratch is a worker's, sized by `rewrite::prepare`.

| rules | all | patterns | `rewrite::build` | linre's count | allocated | passes over a path | a worker's scratch |
|---|---|---|---|---|---|---|---|
| PrestaShop's ten | 10 | 10 | 634.6 us (8616 a) | 49.0 KB | 56.8 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 18.3 us (301 a) | 3.7 KB | 4.9 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 39.5 us (743 a) | 5.8 KB | 8.6 KB | 1 | 41.4 KB |
| one prefix rule | 1 | 0 | 189.6 (7 a) | 0.0 KB | 0.6 KB | 0 | 0.0 KB |
| the most patterns 256 KB holds | 40 | 40 | 3582.7 us (44528 a) | 248.5 KB | 280.2 KB | 1 | 89.9 KB |
| every limit at once | 1064 | 64 | 1087.8 us (16489 a) | 89.5 KB | 388.5 KB | 1 | 41.5 KB |

### Rewrite rules: paths at the engine's one-pass bound (16,384 bytes)

PrestaShop's ten and an eleventh rule whose result is fixed, the bound on the result raised to 1 MB as an administrator must have raised `max_header_size` for such a path to arrive. For each length: a path no rule takes, a path the fixed rule takes, and an image, whose rule places groups (the ten alone, then the eleven, where the set says which rule and that rule is asked for its groups).

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| the eleven: `/2-home_default/{16362 x a}.html` | `-` | 18.4 us | 18.3 us | 18.4 us |
| the eleven: `/download/{16369 x a}.zip` | `/files/latest.zip` | 18.3 us | 23.9 us | 18.4 us |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.4 us | 24.6 us | 24.7 us |
| the eleven: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.7 us | 43.0 us |
| the eleven: `/2-home_default/{16363 x a}.html` | `-` | 18.3 us | 18.3 us | 18.4 us |
| the eleven: `/download/{16370 x a}.zip` | `/files/latest.zip` | 18.3 us | 24.6 us | 18.4 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.6 us | 24.6 us |
| the eleven: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.6 us | 43.0 us |
| the eleven: `/2-home_default/{16364 x a}.html` | `-` | 18.3 us | not asked | 18.4 us |
| the eleven: `/download/{16371 x a}.zip` | `/files/latest.zip` | 18.3 us | not asked | 18.4 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 18.3 us | not asked | 18.4 us |
| the eleven: `/2-home_default/{16365 x a}.jpg` | `414` | 18.3 us | not asked | 18.4 us |
| the eleven: `/2-home_default/{32747 x a}.html` | `-` | 36.7 us | not asked | 36.7 us |
| the eleven: `/download/{32754 x a}.zip` | `/files/latest.zip` | 36.7 us | not asked | 36.8 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 36.7 us | not asked | 36.7 us |
| the eleven: `/2-home_default/{32748 x a}.jpg` | `414` | 36.7 us | not asked | 36.7 us |

### The engine's matchers one at a time, on the first image rule

`Regex::probe` with the three groups the rule places. The table answers whether the pattern matches. The walk is the table and then one more pass for the groups: what the server uses, for a path of at most 16,384 bytes. The backtracker and the simulation are the matchers the server does not use: a pattern that would need them is refused at load, and a path past the bound under a rule that places a group is answered 414. The last column is what a thread's scratch holds after the walk, the backtracker and the simulation.

| path | bytes | matches | table | walk | backtracker | simulation | scratch: walk / backtracker / simulation |
|---|---|---|---|---|---|---|---|
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 33.4 | 84.4 | 180.8 | 1007.4 | 32 / 40 / 35 KB |
| `/2-home_default/hummingbird-printed-t-shirt.html` | 48 | no | 34.0 | 84.0 | 302.6 | 988.0 | 32 / 40 / 35 KB |
| `/2-home_default/{1004 x a}.jpg` | 1024 | yes | 1118.5 | 1577.9 | 3080.6 | 19.2 us | 32 / 40 / 35 KB |
| `/2-home_default/{4076 x a}.jpg` | 4096 | yes | 4563.9 | 6052.8 | does not apply | 76.2 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.jpg` | 16383 | yes | 18.3 us | 24.0 us | does not apply | 304.7 us | 32 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.jpg` | 16384 | yes | 18.4 us | 24.5 us | does not apply | 304.8 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.html` | 16384 | no | 18.3 us | 23.9 us | does not apply | 304.8 us | 32 / 0 / 35 KB |
| `/2-home_default/{16365 x a}.jpg` | 16385 | yes | 18.4 us | does not apply | does not apply | 304.1 us | 0 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.html` | 16385 | no | 18.3 us | does not apply | does not apply | 303.8 us | 0 / 0 / 35 KB |
| `/2-home_default/{32748 x a}.jpg` | 32768 | yes | 36.7 us | does not apply | does not apply | 608.9 us | 0 / 0 / 35 KB |
| `/2-home_default/{32747 x a}.html` | 32768 | no | 36.7 us | does not apply | does not apply | 606.9 us | 0 / 0 / 35 KB |

<!-- exit 0, ended 2026-12-17T03:05:32Z, load average 6.84 11.17 8.40 -->
