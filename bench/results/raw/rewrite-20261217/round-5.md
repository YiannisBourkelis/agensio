<!-- round 5, 2026-12-17T03:09:20Z, pinned to cpu 4, load average 2.04 6.18 6.96 -->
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
| `/men/1-hummingbird-printed-t-shirt.html` | `-` | 3.8 | 4.6 | 9.4 |
| `/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 32.4 | 32.9 | 38.1 |
| `/12345678-large_default/hummingbird-printed-t-shirt.gif` | `-` | 37.9 | 38.3 | 45.5 |
| `/c/3-category_default/clothes.css` | `-` | 22.6 | 23.2 | 27.7 |
| `/apiculture` | `-` | 7.5 | 8.1 | 13.3 |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 32.1 | 102.7 | 126.4 |
| `/21-medium_default/brown-bear-cushion.webp` | `/img/p/2/1/21-medium_default.webp` | 28.8 | 99.9 | 128.4 |
| `/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 38.8 | 139.9 | 202.5 |
| `/c/3-category_default/clothes.jpg` | `/img/c/3-category_default.jpg` | 22.6 | 77.5 | 97.0 |
| `/api` | `/webservice/dispatcher.php?url=` | 4.1 | 23.1 | 31.8 |
| `/api/products/12?display=full` | `/webservice/dispatcher.php?url=products/12&display=full` | 10.2 | 44.6 | 62.7 |
| `/api/a&admin=1` | `/webservice/dispatcher.php?url=a%26admin%3D1` | 9.2 | 42.0 | 71.5 |

### Rewrite rules: the other applications of section 10

Magento (one rule of each kind), WordPress multisite (`no_file` rules), DokuWiki (exact rules, groups in a query, the reader behind everything), files that moved (a prefix, no pattern), and an exception before a catch-all, where the set says which rule and only a rule that places a group asks for its groups.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/static/version1702/frontend/Magento/luma/en_US/css/styles-m.css` | `/static/frontend/Magento/luma/en_US/css/styles-m.css` | 45.7 | 107.4 | 146.5 |
| `/static/frontend/Magento/luma/en_US/css/styles-m.css` | `/static.php?resource=frontend/Magento/luma/en_US/css/styles-m.css` | 36.7 | 89.5 | 112.9 |
| `/media/catalog/product/a/b/shirt.jpg` | `-` | 5.2 | 6.5 | 12.2 |
| `/shop2/wp-admin/post.php?post=7&action=edit` | `/wp-admin/post.php?post=7&action=edit` | 15.1 | 60.1 | 73.4 |
| `/shop2/wp-login.php` | `/wp-login.php` | 11.3 | 52.0 | 61.6 |
| `/shop2/hello-world/` | `-` | 11.2 | 12.8 | 18.5 |
| `/shop2/hello-world/` | `-` | 6.7 | 8.0 | 13.0 |
| `/` | `/doku.php` | 2.2 | 3.2 | 13.6 |
| `/_export/pdf/docs/start` | `/doku.php?do=export_pdf&id=docs/start` | 14.1 | 59.8 | 79.6 |
| `/docs/start?do=edit` | `-` | 3.8 | 5.6 | 16.4 |
| `/docs/start?do=edit` | `/doku.php?id=docs/start&do=edit` | 9.5 | 33.4 | 52.9 |
| `/downloads/2024/report.pdf?v=2` | `/archive/2024/report.pdf?v=2` | no pattern | no pattern | 18.8 |
| `/products/blue-shirt` | `-` | no pattern | no pattern | 3.7 |
| `/api/products/12?display=full` | `=` | 11.1 | 57.1 | 20.5 |
| `/about/team` | `/pages/about/team` | 8.0 | 36.3 | 63.3 |

### Rewrite rules: the most patterns 256 KB holds (40: PrestaShop's ten under 4 first segments)

The bound on what a site's compiled patterns hold is reached before the bound on their number.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 3.7 | 4.6 | 9.4 |
| `/shop3/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 36.6 | 37.0 | 43.0 |
| `/shop0/2-home_default/hummingbird-printed-t-shirt.jpg` | `/shop0/img/p/2/2-home_default.jpg` | 36.2 | 110.3 | 142.6 |
| `/shop3/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/shop3/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 42.2 | 151.0 | 212.3 |
| `/shop3/api/products/12?display=full` | `/shop3/webservice/dispatcher.php?url=products/12&display=full` | 13.1 | 51.9 | 69.5 |

### Rewrite rules: every limit at once (64 patterns, 500 exact rules, 500 prefix rules)

A path no rule takes is asked of all three: the exact rules by hash, the patterns as one set, the prefixes behind the first-byte test.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 2.2 | 3.0 | 20.1 |
| `/moved-9999/2019/05/a-post.html` | `-` | 4.0 | 5.0 | 787.0 |
| `/section-64/2026/a-new-page.html` | `-` | 7.6 | 8.2 | 15.6 |
| `/section-0/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 21.3 | 62.1 | 81.7 |
| `/section-63/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 22.1 | 62.6 | 83.6 |
| `/old/page-998.html` | `/new/page-998` | 4.1 | 5.0 | 14.3 |
| `/moved-999/2019/05/a-post.html?v=2` | `/archive/999/2019/05/a-post.html?v=2` | 4.1 | 5.0 | 678.9 |

### Rewrite rules: building a site's set, and what it holds

`rewrite::build` compiles every rule and joins each kind's patterns. "linre's count" is the patterns and their joint tables as the library counts them (the figure the 256 KB bound is held to); "allocated" is every byte the allocator holds for the built set, its rules' texts and indexes included; the scratch is a worker's, sized by `rewrite::prepare`.

| rules | all | patterns | `rewrite::build` | linre's count | allocated | passes over a path | a worker's scratch |
|---|---|---|---|---|---|---|---|
| PrestaShop's ten | 10 | 10 | 616.8 us (8616 a) | 49.0 KB | 56.8 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 18.0 us (301 a) | 3.7 KB | 4.9 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 39.3 us (743 a) | 5.8 KB | 8.6 KB | 1 | 41.4 KB |
| one prefix rule | 1 | 0 | 191.2 (7 a) | 0.0 KB | 0.6 KB | 0 | 0.0 KB |
| the most patterns 256 KB holds | 40 | 40 | 3529.2 us (44528 a) | 248.5 KB | 280.2 KB | 1 | 89.9 KB |
| every limit at once | 1064 | 64 | 1110.8 us (16489 a) | 89.5 KB | 388.5 KB | 1 | 41.5 KB |

### Rewrite rules: paths at the engine's one-pass bound (16,384 bytes)

PrestaShop's ten and an eleventh rule whose result is fixed, the bound on the result raised to 1 MB as an administrator must have raised `max_header_size` for such a path to arrive. For each length: a path no rule takes, a path the fixed rule takes, and an image, whose rule places groups (the ten alone, then the eleven, where the set says which rule and that rule is asked for its groups).

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| the eleven: `/2-home_default/{16362 x a}.html` | `-` | 17.8 us | 17.8 us | 17.8 us |
| the eleven: `/download/{16369 x a}.zip` | `/files/latest.zip` | 17.8 us | 23.4 us | 17.8 us |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.8 us | 24.0 us | 24.2 us |
| the eleven: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.8 us | 24.0 us | 41.9 us |
| the eleven: `/2-home_default/{16363 x a}.html` | `-` | 17.8 us | 17.8 us | 17.8 us |
| the eleven: `/download/{16370 x a}.zip` | `/files/latest.zip` | 17.8 us | 24.0 us | 17.8 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.8 us | 24.0 us | 24.0 us |
| the eleven: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.8 us | 24.0 us | 41.8 us |
| the eleven: `/2-home_default/{16364 x a}.html` | `-` | 17.8 us | not asked | 17.8 us |
| the eleven: `/download/{16371 x a}.zip` | `/files/latest.zip` | 17.8 us | not asked | 17.8 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 17.8 us | not asked | 17.8 us |
| the eleven: `/2-home_default/{16365 x a}.jpg` | `414` | 17.8 us | not asked | 17.8 us |
| the eleven: `/2-home_default/{32747 x a}.html` | `-` | 35.6 us | not asked | 35.6 us |
| the eleven: `/download/{32754 x a}.zip` | `/files/latest.zip` | 35.6 us | not asked | 35.6 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 35.6 us | not asked | 35.6 us |
| the eleven: `/2-home_default/{32748 x a}.jpg` | `414` | 35.6 us | not asked | 35.6 us |

### The engine's matchers one at a time, on the first image rule

`Regex::probe` with the three groups the rule places. The table answers whether the pattern matches. The walk is the table and then one more pass for the groups: what the server uses, for a path of at most 16,384 bytes. The backtracker and the simulation are the matchers the server does not use: a pattern that would need them is refused at load, and a path past the bound under a rule that places a group is answered 414. The last column is what a thread's scratch holds after the walk, the backtracker and the simulation.

| path | bytes | matches | table | walk | backtracker | simulation | scratch: walk / backtracker / simulation |
|---|---|---|---|---|---|---|---|
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 32.5 | 84.1 | 179.9 | 995.8 | 32 / 40 / 35 KB |
| `/2-home_default/hummingbird-printed-t-shirt.html` | 48 | no | 33.2 | 83.5 | 290.5 | 972.4 | 32 / 40 / 35 KB |
| `/2-home_default/{1004 x a}.jpg` | 1024 | yes | 1085.1 | 1535.4 | 3027.8 | 19.0 us | 32 / 40 / 35 KB |
| `/2-home_default/{4076 x a}.jpg` | 4096 | yes | 4423.9 | 6029.6 | does not apply | 75.6 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.jpg` | 16383 | yes | 17.8 us | 24.0 us | does not apply | 302.1 us | 32 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.jpg` | 16384 | yes | 17.8 us | 23.3 us | does not apply | 302.3 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.html` | 16384 | no | 17.8 us | 24.0 us | does not apply | 302.3 us | 32 / 0 / 35 KB |
| `/2-home_default/{16365 x a}.jpg` | 16385 | yes | 17.8 us | does not apply | does not apply | 302.4 us | 0 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.html` | 16385 | no | 17.8 us | does not apply | does not apply | 302.2 us | 0 / 0 / 35 KB |
| `/2-home_default/{32748 x a}.jpg` | 32768 | yes | 35.5 us | does not apply | does not apply | 604.6 us | 0 / 0 / 35 KB |
| `/2-home_default/{32747 x a}.html` | 32768 | no | 35.6 us | does not apply | does not apply | 604.7 us | 0 / 0 / 35 KB |

<!-- exit 0, ended 2026-12-17T03:10:23Z, load average 2.19 5.46 6.67 -->
