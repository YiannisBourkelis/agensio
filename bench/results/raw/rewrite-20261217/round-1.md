<!-- round 1, 2026-12-17T03:03:21Z, pinned to cpu 9, load average 7.93 12.54 8.31 -->
### Rewrite rules: a site without any

| `rewrite::apply` on an empty set | the test a caller makes first (`RuleSet::empty`) |
|---|---|
| 2.7 | 1.5 |

### Rewrite rules: PrestaShop's ten (design section 10)

Eight image rules, the category images and the webservice, every rule placing groups: the set finds the rule and its groups in one call. `rewrite::apply` is that call and then the writer.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/` | `-` | 2.2 | 2.9 | 8.1 |
| `/index.php?controller=cart` | `-` | 3.7 | 4.6 | 9.3 |
| `/men/1-hummingbird-printed-t-shirt.html` | `-` | 3.7 | 4.6 | 9.3 |
| `/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 33.4 | 33.9 | 39.0 |
| `/12345678-large_default/hummingbird-printed-t-shirt.gif` | `-` | 38.0 | 38.5 | 47.9 |
| `/c/3-category_default/clothes.css` | `-` | 23.6 | 23.8 | 28.3 |
| `/apiculture` | `-` | 7.3 | 7.8 | 14.2 |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 33.4 | 106.5 | 131.1 |
| `/21-medium_default/brown-bear-cushion.webp` | `/img/p/2/1/21-medium_default.webp` | 30.3 | 103.0 | 136.4 |
| `/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 39.0 | 156.3 | 211.2 |
| `/c/3-category_default/clothes.jpg` | `/img/c/3-category_default.jpg` | 23.1 | 78.9 | 98.8 |
| `/api` | `/webservice/dispatcher.php?url=` | 4.0 | 23.4 | 33.3 |
| `/api/products/12?display=full` | `/webservice/dispatcher.php?url=products/12&display=full` | 9.9 | 45.7 | 65.8 |
| `/api/a&admin=1` | `/webservice/dispatcher.php?url=a%26admin%3D1` | 8.9 | 42.4 | 72.9 |

### Rewrite rules: the other applications of section 10

Magento (one rule of each kind), WordPress multisite (`no_file` rules), DokuWiki (exact rules, groups in a query, the reader behind everything), files that moved (a prefix, no pattern), and an exception before a catch-all, where the set says which rule and only a rule that places a group asks for its groups.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/static/version1702/frontend/Magento/luma/en_US/css/styles-m.css` | `/static/frontend/Magento/luma/en_US/css/styles-m.css` | 46.9 | 111.1 | 149.1 |
| `/static/frontend/Magento/luma/en_US/css/styles-m.css` | `/static.php?resource=frontend/Magento/luma/en_US/css/styles-m.css` | 37.6 | 91.7 | 115.1 |
| `/media/catalog/product/a/b/shirt.jpg` | `-` | 5.2 | 6.4 | 11.7 |
| `/shop2/wp-admin/post.php?post=7&action=edit` | `/wp-admin/post.php?post=7&action=edit` | 16.0 | 60.0 | 79.6 |
| `/shop2/wp-login.php` | `/wp-login.php` | 12.0 | 51.5 | 67.5 |
| `/shop2/hello-world/` | `-` | 11.5 | 13.4 | 24.0 |
| `/shop2/hello-world/` | `-` | 6.8 | 7.9 | 13.1 |
| `/` | `/doku.php` | 2.2 | 2.9 | 13.5 |
| `/_export/pdf/docs/start` | `/doku.php?do=export_pdf&id=docs/start` | 14.4 | 57.5 | 79.6 |
| `/docs/start?do=edit` | `-` | 3.8 | 4.6 | 16.4 |
| `/docs/start?do=edit` | `/doku.php?id=docs/start&do=edit` | 8.7 | 32.7 | 46.1 |
| `/downloads/2024/report.pdf?v=2` | `/archive/2024/report.pdf?v=2` | no pattern | no pattern | 16.6 |
| `/products/blue-shirt` | `-` | no pattern | no pattern | 3.7 |
| `/api/products/12?display=full` | `=` | 10.0 | 57.9 | 18.6 |
| `/about/team` | `/pages/about/team` | 7.4 | 38.2 | 63.9 |

### Rewrite rules: the most patterns 256 KB holds (40: PrestaShop's ten under 4 first segments)

The bound on what a site's compiled patterns hold is reached before the bound on their number.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 6.5 | 6.4 | 15.1 |
| `/shop3/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 39.9 | 42.2 | 49.6 |
| `/shop0/2-home_default/hummingbird-printed-t-shirt.jpg` | `/shop0/img/p/2/2-home_default.jpg` | 42.8 | 125.5 | 152.0 |
| `/shop3/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/shop3/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 47.1 | 176.4 | 248.8 |
| `/shop3/api/products/12?display=full` | `/shop3/webservice/dispatcher.php?url=products/12&display=full` | 21.4 | 63.8 | 84.1 |

### Rewrite rules: every limit at once (64 patterns, 500 exact rules, 500 prefix rules)

A path no rule takes is asked of all three: the exact rules by hash, the patterns as one set, the prefixes behind the first-byte test.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 3.2 | 4.0 | 30.9 |
| `/moved-9999/2019/05/a-post.html` | `-` | 6.2 | 6.3 | 1137.1 |
| `/section-64/2026/a-new-page.html` | `-` | 10.2 | 10.6 | 18.2 |
| `/section-0/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 26.2 | 73.3 | 90.8 |
| `/section-63/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 32.4 | 70.7 | 101.3 |
| `/old/page-998.html` | `/new/page-998` | 6.1 | 5.7 | 17.5 |
| `/moved-999/2019/05/a-post.html?v=2` | `/archive/999/2019/05/a-post.html?v=2` | 3.8 | 5.1 | 765.4 |

### Rewrite rules: building a site's set, and what it holds

`rewrite::build` compiles every rule and joins each kind's patterns. "linre's count" is the patterns and their joint tables as the library counts them (the figure the 256 KB bound is held to); "allocated" is every byte the allocator holds for the built set, its rules' texts and indexes included; the scratch is a worker's, sized by `rewrite::prepare`.

| rules | all | patterns | `rewrite::build` | linre's count | allocated | passes over a path | a worker's scratch |
|---|---|---|---|---|---|---|---|
| PrestaShop's ten | 10 | 10 | 667.2 us (8616 a) | 49.0 KB | 56.8 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 19.9 us (301 a) | 3.7 KB | 4.9 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 42.7 us (743 a) | 5.8 KB | 8.6 KB | 1 | 41.4 KB |
| one prefix rule | 1 | 0 | 197.2 (7 a) | 0.0 KB | 0.6 KB | 0 | 0.0 KB |
| the most patterns 256 KB holds | 40 | 40 | 4108.4 us (44528 a) | 248.5 KB | 280.2 KB | 1 | 89.9 KB |
| every limit at once | 1064 | 64 | 1164.4 us (16489 a) | 89.5 KB | 388.5 KB | 1 | 41.5 KB |

### Rewrite rules: paths at the engine's one-pass bound (16,384 bytes)

PrestaShop's ten and an eleventh rule whose result is fixed, the bound on the result raised to 1 MB as an administrator must have raised `max_header_size` for such a path to arrive. For each length: a path no rule takes, a path the fixed rule takes, and an image, whose rule places groups (the ten alone, then the eleven, where the set says which rule and that rule is asked for its groups).

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| the eleven: `/2-home_default/{16362 x a}.html` | `-` | 18.9 us | 19.0 us | 18.9 us |
| the eleven: `/download/{16369 x a}.zip` | `/files/latest.zip` | 19.0 us | 25.7 us | 19.0 us |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 19.0 us | 27.5 us | 28.8 us |
| the eleven: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 19.1 us | 26.6 us | 46.0 us |
| the eleven: `/2-home_default/{16363 x a}.html` | `-` | 19.0 us | 19.1 us | 19.0 us |
| the eleven: `/download/{16370 x a}.zip` | `/files/latest.zip` | 18.9 us | 27.5 us | 19.1 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 19.1 us | 28.2 us | 25.8 us |
| the eleven: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 19.0 us | 27.8 us | 48.2 us |
| the eleven: `/2-home_default/{16364 x a}.html` | `-` | 18.9 us | not asked | 19.0 us |
| the eleven: `/download/{16371 x a}.zip` | `/files/latest.zip` | 18.9 us | not asked | 19.0 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 19.0 us | not asked | 19.1 us |
| the eleven: `/2-home_default/{16365 x a}.jpg` | `414` | 19.1 us | not asked | 19.1 us |
| the eleven: `/2-home_default/{32747 x a}.html` | `-` | 38.0 us | not asked | 38.0 us |
| the eleven: `/download/{32754 x a}.zip` | `/files/latest.zip` | 37.8 us | not asked | 38.0 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 37.9 us | not asked | 38.0 us |
| the eleven: `/2-home_default/{32748 x a}.jpg` | `414` | 38.0 us | not asked | 38.0 us |

### The engine's matchers one at a time, on the first image rule

`Regex::probe` with the three groups the rule places. The table answers whether the pattern matches. The walk is the table and then one more pass for the groups: what the server uses, for a path of at most 16,384 bytes. The backtracker and the simulation are the matchers the server does not use: a pattern that would need them is refused at load, and a path past the bound under a rule that places a group is answered 414. The last column is what a thread's scratch holds after the walk, the backtracker and the simulation.

| path | bytes | matches | table | walk | backtracker | simulation | scratch: walk / backtracker / simulation |
|---|---|---|---|---|---|---|---|
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 52.4 | 115.8 | 220.4 | 930.3 | 32 / 40 / 35 KB |
| `/2-home_default/hummingbird-printed-t-shirt.html` | 48 | no | 54.4 | 118.6 | 365.0 | 900.3 | 32 / 40 / 35 KB |
| `/2-home_default/{1004 x a}.jpg` | 1024 | yes | 1191.8 | 1963.7 | 3227.6 | 17.2 us | 32 / 40 / 35 KB |
| `/2-home_default/{4076 x a}.jpg` | 4096 | yes | 4742.0 | 7647.6 | does not apply | 68.8 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.jpg` | 16383 | yes | 19.1 us | 31.6 us | does not apply | 274.2 us | 32 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.jpg` | 16384 | yes | 18.8 us | 30.7 us | does not apply | 281.2 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.html` | 16384 | no | 18.7 us | 25.3 us | does not apply | 278.4 us | 32 / 0 / 35 KB |
| `/2-home_default/{16365 x a}.jpg` | 16385 | yes | 18.9 us | does not apply | does not apply | 276.7 us | 0 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.html` | 16385 | no | 18.8 us | does not apply | does not apply | 275.8 us | 0 / 0 / 35 KB |
| `/2-home_default/{32748 x a}.jpg` | 32768 | yes | 37.7 us | does not apply | does not apply | 552.1 us | 0 / 0 / 35 KB |
| `/2-home_default/{32747 x a}.html` | 32768 | no | 37.6 us | does not apply | does not apply | 553.2 us | 0 / 0 / 35 KB |

<!-- exit 0, ended 2026-12-17T03:04:25Z, load average 13.24 12.97 8.73 -->
