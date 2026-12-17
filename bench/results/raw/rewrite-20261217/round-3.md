<!-- round 3, 2026-12-17T03:05:35Z, pinned to cpu 4, load average 6.69 11.07 8.38 -->
### Rewrite rules: a site without any

| `rewrite::apply` on an empty set | the test a caller makes first (`RuleSet::empty`) |
|---|---|
| 2.7 | 1.5 |

### Rewrite rules: PrestaShop's ten (design section 10)

Eight image rules, the category images and the webservice, every rule placing groups: the set finds the rule and its groups in one call. `rewrite::apply` is that call and then the writer.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/` | `-` | 2.2 | 2.9 | 8.2 |
| `/index.php?controller=cart` | `-` | 3.8 | 4.6 | 9.4 |
| `/men/1-hummingbird-printed-t-shirt.html` | `-` | 3.7 | 4.6 | 9.4 |
| `/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 32.5 | 33.0 | 38.2 |
| `/12345678-large_default/hummingbird-printed-t-shirt.gif` | `-` | 37.2 | 37.7 | 45.1 |
| `/c/3-category_default/clothes.css` | `-` | 22.7 | 23.3 | 27.7 |
| `/apiculture` | `-` | 7.2 | 7.8 | 13.4 |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 32.2 | 102.9 | 141.2 |
| `/21-medium_default/brown-bear-cushion.webp` | `/img/p/2/1/21-medium_default.webp` | 28.9 | 101.2 | 140.8 |
| `/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 38.2 | 139.5 | 217.4 |
| `/c/3-category_default/clothes.jpg` | `/img/c/3-category_default.jpg` | 22.6 | 78.6 | 99.6 |
| `/api` | `/webservice/dispatcher.php?url=` | 4.0 | 23.4 | 32.1 |
| `/api/products/12?display=full` | `/webservice/dispatcher.php?url=products/12&display=full` | 9.9 | 44.9 | 63.1 |
| `/api/a&admin=1` | `/webservice/dispatcher.php?url=a%26admin%3D1` | 8.8 | 42.1 | 71.7 |

### Rewrite rules: the other applications of section 10

Magento (one rule of each kind), WordPress multisite (`no_file` rules), DokuWiki (exact rules, groups in a query, the reader behind everything), files that moved (a prefix, no pattern), and an exception before a catch-all, where the set says which rule and only a rule that places a group asks for its groups.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/static/version1702/frontend/Magento/luma/en_US/css/styles-m.css` | `/static/frontend/Magento/luma/en_US/css/styles-m.css` | 46.2 | 109.9 | 150.3 |
| `/static/frontend/Magento/luma/en_US/css/styles-m.css` | `/static.php?resource=frontend/Magento/luma/en_US/css/styles-m.css` | 37.4 | 92.9 | 113.6 |
| `/media/catalog/product/a/b/shirt.jpg` | `-` | 5.6 | 6.8 | 11.7 |
| `/shop2/wp-admin/post.php?post=7&action=edit` | `/wp-admin/post.php?post=7&action=edit` | 15.2 | 59.1 | 74.3 |
| `/shop2/wp-login.php` | `/wp-login.php` | 11.3 | 50.6 | 62.2 |
| `/shop2/hello-world/` | `-` | 11.2 | 12.8 | 18.6 |
| `/shop2/hello-world/` | `-` | 6.7 | 8.7 | 14.1 |
| `/` | `/doku.php` | 2.2 | 2.9 | 13.7 |
| `/_export/pdf/docs/start` | `/doku.php?do=export_pdf&id=docs/start` | 14.1 | 56.3 | 78.7 |
| `/docs/start?do=edit` | `-` | 3.8 | 4.6 | 16.3 |
| `/docs/start?do=edit` | `/doku.php?id=docs/start&do=edit` | 8.6 | 35.3 | 48.9 |
| `/downloads/2024/report.pdf?v=2` | `/archive/2024/report.pdf?v=2` | no pattern | no pattern | 17.0 |
| `/products/blue-shirt` | `-` | no pattern | no pattern | 3.7 |
| `/api/products/12?display=full` | `=` | 9.8 | 56.9 | 18.3 |
| `/about/team` | `/pages/about/team` | 7.2 | 36.4 | 57.8 |

### Rewrite rules: the most patterns 256 KB holds (40: PrestaShop's ten under 4 first segments)

The bound on what a site's compiled patterns hold is reached before the bound on their number.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 3.7 | 4.6 | 9.4 |
| `/shop3/2-home_default/hummingbird-printed-t-shirt.html` | `-` | 36.6 | 36.9 | 44.0 |
| `/shop0/2-home_default/hummingbird-printed-t-shirt.jpg` | `/shop0/img/p/2/2-home_default.jpg` | 36.1 | 109.2 | 150.4 |
| `/shop3/12345678-large_default/hummingbird-printed-t-shirt.avif` | `/shop3/img/p/1/2/3/4/5/6/7/8/12345678-large_default.avif` | 42.2 | 145.9 | 225.2 |
| `/shop3/api/products/12?display=full` | `/shop3/webservice/dispatcher.php?url=products/12&display=full` | 12.9 | 51.5 | 69.6 |

### Rewrite rules: every limit at once (64 patterns, 500 exact rules, 500 prefix rules)

A path no rule takes is asked of all three: the exact rules by hash, the patterns as one set, the prefixes behind the first-byte test.

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| `/index.php` | `-` | 2.2 | 3.1 | 20.3 |
| `/moved-9999/2019/05/a-post.html` | `-` | 3.7 | 5.0 | 753.2 |
| `/section-64/2026/a-new-page.html` | `-` | 7.2 | 8.1 | 15.8 |
| `/section-0/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 21.4 | 65.3 | 81.8 |
| `/section-63/2026/a-new-page.html` | `/pages/2026/a-new-page.html` | 22.1 | 64.4 | 81.6 |
| `/old/page-998.html` | `/new/page-998` | 3.7 | 5.0 | 14.4 |
| `/moved-999/2019/05/a-post.html?v=2` | `/archive/999/2019/05/a-post.html?v=2` | 3.8 | 5.0 | 778.2 |

### Rewrite rules: building a site's set, and what it holds

`rewrite::build` compiles every rule and joins each kind's patterns. "linre's count" is the patterns and their joint tables as the library counts them (the figure the 256 KB bound is held to); "allocated" is every byte the allocator holds for the built set, its rules' texts and indexes included; the scratch is a worker's, sized by `rewrite::prepare`.

| rules | all | patterns | `rewrite::build` | linre's count | allocated | passes over a path | a worker's scratch |
|---|---|---|---|---|---|---|---|
| PrestaShop's ten | 10 | 10 | 614.1 us (8616 a) | 49.0 KB | 56.8 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 17.6 us (301 a) | 3.7 KB | 4.9 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 39.9 us (743 a) | 5.8 KB | 8.6 KB | 1 | 41.4 KB |
| one prefix rule | 1 | 0 | 189.3 (7 a) | 0.0 KB | 0.6 KB | 0 | 0.0 KB |
| the most patterns 256 KB holds | 40 | 40 | 3525.5 us (44528 a) | 248.5 KB | 280.2 KB | 1 | 89.9 KB |
| every limit at once | 1064 | 64 | 1112.3 us (16489 a) | 89.5 KB | 388.5 KB | 1 | 41.5 KB |

### Rewrite rules: paths at the engine's one-pass bound (16,384 bytes)

PrestaShop's ten and an eleventh rule whose result is fixed, the bound on the result raised to 1 MB as an administrator must have raised `max_header_size` for such a path to arrive. For each length: a path no rule takes, a path the fixed rule takes, and an image, whose rule places groups (the ten alone, then the eleven, where the set says which rule and that rule is asked for its groups).

| request | answered as | which rule (`Set::first`) | rule and groups (`Set::match`) | `rewrite::apply` |
|---|---|---|---|---|
| the eleven: `/2-home_default/{16362 x a}.html` | `-` | 17.8 us | 17.8 us | 17.8 us |
| the eleven: `/download/{16369 x a}.zip` | `/files/latest.zip` | 17.8 us | 23.2 us | 17.8 us |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.8 us | 24.0 us | 24.0 us |
| the eleven: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.8 us | 24.0 us | 41.9 us |
| the eleven: `/2-home_default/{16363 x a}.html` | `-` | 17.8 us | 17.8 us | 17.8 us |
| the eleven: `/download/{16370 x a}.zip` | `/files/latest.zip` | 17.8 us | 23.3 us | 17.8 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.8 us | 24.0 us | 24.0 us |
| the eleven: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 17.8 us | 24.0 us | 41.9 us |
| the eleven: `/2-home_default/{16364 x a}.html` | `-` | 17.8 us | not asked | 17.8 us |
| the eleven: `/download/{16371 x a}.zip` | `/files/latest.zip` | 17.8 us | not asked | 17.8 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 17.8 us | not asked | 17.8 us |
| the eleven: `/2-home_default/{16365 x a}.jpg` | `414` | 17.8 us | not asked | 17.8 us |
| the eleven: `/2-home_default/{32747 x a}.html` | `-` | 35.6 us | not asked | 35.6 us |
| the eleven: `/download/{32754 x a}.zip` | `/files/latest.zip` | 35.6 us | not asked | 35.7 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 35.6 us | not asked | 35.6 us |
| the eleven: `/2-home_default/{32748 x a}.jpg` | `414` | 35.6 us | not asked | 35.6 us |

### The engine's matchers one at a time, on the first image rule

`Regex::probe` with the three groups the rule places. The table answers whether the pattern matches. The walk is the table and then one more pass for the groups: what the server uses, for a path of at most 16,384 bytes. The backtracker and the simulation are the matchers the server does not use: a pattern that would need them is refused at load, and a path past the bound under a rule that places a group is answered 414. The last column is what a thread's scratch holds after the walk, the backtracker and the simulation.

| path | bytes | matches | table | walk | backtracker | simulation | scratch: walk / backtracker / simulation |
|---|---|---|---|---|---|---|---|
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 32.6 | 86.5 | 178.7 | 989.6 | 32 / 40 / 35 KB |
| `/2-home_default/hummingbird-printed-t-shirt.html` | 48 | no | 33.2 | 86.6 | 285.2 | 965.6 | 32 / 40 / 35 KB |
| `/2-home_default/{1004 x a}.jpg` | 1024 | yes | 1085.9 | 1538.6 | 3027.3 | 18.9 us | 32 / 40 / 35 KB |
| `/2-home_default/{4076 x a}.jpg` | 4096 | yes | 4431.3 | 6027.8 | does not apply | 75.3 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.jpg` | 16383 | yes | 17.8 us | 24.0 us | does not apply | 300.8 us | 32 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.jpg` | 16384 | yes | 17.8 us | 23.6 us | does not apply | 301.2 us | 32 / 0 / 35 KB |
| `/2-home_default/{16363 x a}.html` | 16384 | no | 17.8 us | 24.0 us | does not apply | 301.2 us | 32 / 0 / 35 KB |
| `/2-home_default/{16365 x a}.jpg` | 16385 | yes | 17.8 us | does not apply | does not apply | 301.3 us | 0 / 0 / 35 KB |
| `/2-home_default/{16364 x a}.html` | 16385 | no | 17.8 us | does not apply | does not apply | 300.9 us | 0 / 0 / 35 KB |
| `/2-home_default/{32748 x a}.jpg` | 32768 | yes | 35.6 us | does not apply | does not apply | 602.0 us | 0 / 0 / 35 KB |
| `/2-home_default/{32747 x a}.html` | 32768 | no | 35.7 us | does not apply | does not apply | 602.0 us | 0 / 0 / 35 KB |

<!-- exit 0, ended 2026-12-17T03:06:37Z, load average 3.96 9.48 8.00 -->
