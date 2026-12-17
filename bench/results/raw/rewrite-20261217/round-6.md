<!-- round 6, 2026-12-17T03:10:26Z, pinned to cpu 3, load average 2.18 5.41 6.64 -->
### Rewrite rules: a site without any

| `rewrite::apply` on an empty set | the test a caller makes first (`RuleSet::empty`) |
|---|---|
| 2.6 | 1.5 |

### Rewrite rules: PrestaShop's ten (design section 10)

Eight image rules, the category images and the webservice, every rule placing groups: the set finds the rule and its groups in one call. `rewrite::apply` is that call and then the writer.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/` | `-` | 2.1 | 2.8 | 11.1 |
| `/index.php?controller=cart` | `-` | 3.6 | 4.4 | 12.0 |
| `/men/1-hummingbird-printed-t-shirt.html` | `-` | 3.6 | 4.4 | 12.0 |
| `/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 38.6 | 39.1 | 47.4 |
| `/12345678-large_default/hummingbird-printed-t-shirt.gif` | `-` | 37.4 | 37.8 | 50.6 |
| `/c/3-category_default/clothes.css` | `-` | 22.4 | 22.9 | 30.9 |
| `/apiculture` | `-` | 7.0 | 7.5 | 14.1 |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 38.2 | 101.3 | 127.8 |
| `/21-medium_default/brown-bear-cushion.webp` | `/img/p/2/1/21-medium_default.webp` | 28.4 | 99.0 | 129.3 |
| `/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 38.3 | 137.1 | 201.0 |
| `/c/3-category_default/clothes.jpg` | `/img/c/3-category_default.jpg` | 22.2 | 77.5 | 96.9 |
| `/api` | `/webservice/dispatcher.php?url=` | 3.8 | 22.5 | 32.1 |
| `/api/products/12?display=full` | `/webservice/dispatcher.php?url=products/12&display=full` | 9.6 | 43.8 | 61.6 |
| `/api/a&admin=1` | `/webservice/dispatcher.php?url=a%26admin%3D1` | 8.6 | 41.3 | 69.8 |

### Rewrite rules: the other applications of section 10

Magento (one rule of each kind), WordPress multisite (`no_file` rules), DokuWiki (exact rules, groups in a query, the reader behind everything), files that moved (a prefix, no pattern), and an exception before a catch-all, where the set says which rule and only a rule that places a group asks for its groups.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/static/version1702/frontend/Magento/luma/en_US/css/styles-m.css` | `/static/frontend/Magento/luma/en_US/css/styles-m.css` | 47.1 | 106.9 | 151.2 |
| `/static/frontend/Magento/luma/en_US/css/styles-m.css` | `/static.php?resource=frontend/Magento/luma/en_US/css/styles-m.css` | 36.1 | 90.5 | 112.4 |
| `/media/catalog/product/a/b/shirt.jpg` | `-` | 5.1 | 6.8 | 14.6 |
| `/shop2/wp-admin/post.php?post=7&action=edit` | `/wp-admin/post.php?post=7&action=edit` | 14.9 | 58.1 | 72.3 |
| `/shop2/wp-login.php` | `/wp-login.php` | 11.1 | 49.5 | 60.8 |
| `/shop2/hello-world/` | `-` | 10.9 | 12.6 | 19.6 |
| `/shop2/hello-world/` | `-` | 6.5 | 7.7 | 15.2 |
| `/` | `/doku.php` | 2.1 | 2.8 | 13.0 |
| `/_export/pdf/docs/start` | `/doku.php?do=export_pdf&id=docs/start` | 13.8 | 54.9 | 75.8 |
| `/docs/start?do=edit` | `-` | 3.7 | 4.4 | 17.9 |
| `/docs/start?do=edit` | `/doku.php?id=docs/start&do=edit` | 8.4 | 31.7 | 46.6 |
| `/downloads/2024/report.pdf?v=2` | `/archive/2024/report.pdf?v=2` | no pattern | no pattern | 16.0 |
| `/products/blue-shirt` | `-` | no pattern | no pattern | 3.6 |
| `/api/products/12?display=full` | `=` | 9.6 | 54.5 | 19.0 |
| `/about/team` | `/pages/about/team` | 7.0 | 35.6 | 57.7 |

### Rewrite rules: the most patterns 256 KB holds (40: PrestaShop's ten under 4 first segments)

The bound on what a site's compiled patterns hold is reached before the bound on their number.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 3.6 | 4.5 | 12.0 |
| `/shop3/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 36.0 | 36.4 | 44.9 |
| `/shop0/2-home_default/hummingbird-printed-t-shirt.jpg` | `/shop0/img/p/2/2-home_default.jpg` | 35.7 | 107.5 | 134.4 |
| `/shop3/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/shop3/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 41.6 | 144.8 | 213.5 |
| `/shop3/api/products/12?display=full` | `/shop3/webservice/dispatcher.php?url=products/12&display=full` | 12.7 | 50.5 | 69.5 |

### Rewrite rules: every limit at once (64 patterns, 500 exact rules, 500 prefix rules)

A path no rule takes is asked of all three: the exact rules by hash, the patterns as one set, the prefixes behind the first-byte test.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 2.1 | 2.8 | 20.8 |
| `/moved-9999/2019/05/a-post.html` | `-` | 3.6 | 4.5 | 711.8 |
| `/section-64/2026/a-new-page.html` | `-` | 7.0 | 7.5 | 17.3 |
| `/section-0/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 21.1 | 60.9 | 81.4 |
| `/section-63/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 21.7 | 61.7 | 80.1 |
| `/old/page-998.html` | `/new/page-998` | 3.6 | 4.4 | 13.8 |
| `/moved-999/2019/05/a-post.html?v=2` | `/archive/999/2019/05/a-post.html?v=2` | 3.6 | 4.4 | 673.2 |

### Rewrite rules: building a site's set, and what it holds

`rewrite::build` compiles every rule and joins each kind's patterns. "linre's count" is the patterns and their joint tables as the library counts them (the figure the 256 KB bound is held to); "allocated" is every byte the allocator holds for the built set, its rules' texts and indexes included; the scratch is a worker's, sized by `rewrite::prepare`.

| rules | all | patterns | `rewrite::build` | linre's count | allocated | passes over a path | a worker's scratch |
|---|---|---|---|---|---|---|---|
| PrestaShop's ten | 10 | 10 | 592.5 us (8616 a) | 49.0 KB | 56.8 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 17.1 us (301 a) | 3.7 KB | 4.9 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 37.9 us (743 a) | 5.8 KB | 8.6 KB | 1 | 41.4 KB |
| one prefix rule | 1 | 0 | 184.0 (7 a) | 0.0 KB | 0.6 KB | 0 | 0.0 KB |
| the most patterns 256 KB holds | 40 | 40 | 3427.9 us (44528 a) | 248.5 KB | 280.2 KB | 1 | 89.9 KB |
| every limit at once | 1064 | 64 | 1028.4 us (16489 a) | 89.5 KB | 388.5 KB | 1 | 41.5 KB |

### Rewrite rules: paths at the engine's one-pass bound (16,384 bytes)

PrestaShop's ten and an eleventh rule whose result is fixed, the bound on the result raised to 1 MB as an administrator must have raised `max_header_size` for such a path to arrive. For each length: a path no rule takes, a path the fixed rule takes, and an image, whose rule places groups (the ten alone, then the eleven, where the set says which rule and that rule is asked for its groups).

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| the eleven: `/2-home_default/{16362 x a}.html` | `-` | 17.6 us | 17.6 us | 17.6 us |
| the eleven: `/download/{16369 x a}.zip` | `/files/latest.zip` | 17.6 us | 23.5 us | 17.6 us |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.6 us | 23.7 us | 23.7 us |
| the eleven: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.6 us | 23.7 us | 41.3 us |
| the eleven: `/2-home_default/{16363 x a}.html` | `-` | 17.6 us | 17.6 us | 17.6 us |
| the eleven: `/download/{16370 x a}.zip` | `/files/latest.zip` | 17.6 us | 23.1 us | 17.6 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.6 us | 23.7 us | 23.7 us |
| the eleven: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.6 us | 23.7 us | 41.3 us |
| the eleven: `/2-home_default/{16364 x a}.html` | `-` | 17.6 us | not asked | 17.6 us |
| the eleven: `/download/{16371 x a}.zip` | `/files/latest.zip` | 17.6 us | not asked | 17.7 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 17.6 us | not asked | 17.6 us |
| the eleven: `/2-home_default/{16365 x a}.jpg` | `414` | 17.6 us | not asked | 17.6 us |
| the eleven: `/2-home_default/{32747 x a}.html` | `-` | 35.3 us | not asked | 35.2 us |
| the eleven: `/download/{32754 x a}.zip` | `/files/latest.zip` | 35.3 us | not asked | 35.3 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 35.3 us | not asked | 35.3 us |
| the eleven: `/2-home_default/{32748 x a}.jpg` | `414` | 35.2 us | not asked | 35.3 us |

### The engine's matchers one at a time, on the first image rule

`Regex::probe` with the three groups the rule places. The table answers whether the pattern matches. The walk is the table and then one more pass for the groups: what the server uses, for a path of at most 16,384 bytes. The backtracker and the simulation are the matchers the server does not use: a pattern that would need them is refused at load, and a path past the bound under a rule that places a group is answered 414. The last column is what a thread's scratch holds after the walk, the backtracker and the simulation.

| path | bytes | matches | table | walk | backtracker | simulation | scratch: walk / backtracker / simulation |
|---|---|---|---|---|---|---|---|
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 32.1 | 81.5 | 167.7 | 960.7 | 32 / 40 / 35 KB |
| `/2-home_default/hummingbird-printed-t-shirt.html` | 48 | no | 32.7 | 80.8 | 277.6 | 938.8 | 32 / 40 / 35 KB |
| `/2-home_default/{1004 x a}.jpg` | 1024 | yes | 1074.7 | 1515.8 | 2952.7 | 18.3 us | 32 / 40 / 35 KB |
| `/2-home_default/{4076 x a}.jpg` | 4096 | yes | 4385.1 | 5938.6 | does not apply | 72.9 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.jpg` | 16383 | yes | 17.6 us | 23.6 us | does not apply | 292.0 us | 32 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.jpg` | 16384 | yes | 17.6 us | 23.6 us | does not apply | 291.8 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.html` | 16384 | no | 17.6 us | 23.5 us | does not apply | 291.5 us | 32 / 0 / 35 KB |
| `/2-home_default/{16365 x a}.jpg` | 16385 | yes | 17.6 us | does not apply | does not apply | 292.0 us | 0 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.html` | 16385 | no | 17.6 us | does not apply | does not apply | 291.9 us | 0 / 0 / 35 KB |
| `/2-home_default/{32748 x a}.jpg` | 32768 | yes | 35.3 us | does not apply | does not apply | 583.4 us | 0 / 0 / 35 KB |
| `/2-home_default/{32747 x a}.html` | 32768 | no | 35.3 us | does not apply | does not apply | 582.4 us | 0 / 0 / 35 KB |

<!-- exit 0, ended 2026-12-17T03:11:28Z, load average 2.18 4.81 6.36 -->
