// Go's regexp (what Caddy and Traefik match with) on the rows of lib/linre/bench/bench.cpp, by that
// program's method: nanoseconds a call, the fastest of nine samples of at least 20 ms each, and heap
// allocations a call; then what a compiled pattern holds.
//
//   docker run --rm -m 8g --cpuset-cpus 3 -v "$PWD":/work -w /work golang:1.27-trixie \
//       sh -c "go build -o /tmp/go_regexp bench/results/raw/regex-servers-20261217/go_regexp.go && /tmp/go_regexp"
//
// "whether" is MatchString. "groups" is FindStringSubmatch, the call Caddy's path_regexp matcher
// makes (modules/caddyhttp/matchers.go, MatchRegexp.Match); "groups, positions" is
// FindStringSubmatchIndex, the cheapest call that says where each group lies. A row of several rules
// asks them in order until one matches.
package main

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var sink int

type cell struct {
	ns     float64
	allocs float64
}

func measure(call func() int) cell {
	const want = 2e7
	n := 1
	for {
		t0 := time.Now()
		for k := 0; k < n; k++ {
			sink += call()
		}
		ns := float64(time.Since(t0).Nanoseconds())
		if ns >= want || n >= 1<<30 {
			break
		}
		if ns < want/100 {
			n *= 10
		} else {
			n *= 2
		}
	}
	c := cell{ns: 1e300}
	var m0, m1 runtime.MemStats
	for sample := 0; sample < 9; sample++ {
		runtime.ReadMemStats(&m0)
		t0 := time.Now()
		for k := 0; k < n; k++ {
			sink += call()
		}
		ns := float64(time.Since(t0).Nanoseconds()) / float64(n)
		runtime.ReadMemStats(&m1)
		if ns < c.ns {
			c.ns = ns
		}
		c.allocs = float64(m1.Mallocs-m0.Mallocs) / float64(n)
	}
	return c
}

func show(c cell) string {
	var s string
	switch {
	case c.ns >= 1e6:
		s = fmt.Sprintf("%.1f ms", c.ns/1e6)
	case c.ns >= 1e4:
		s = fmt.Sprintf("%.1f us", c.ns/1e3)
	default:
		s = fmt.Sprintf("%.1f", c.ns)
	}
	if c.allocs >= 0.5 {
		s += fmt.Sprintf(" (%.0f a)", c.allocs)
	}
	return s
}

type row struct {
	label    string
	patterns []string
	text     string
}

func run(r row) {
	res := make([]*regexp.Regexp, len(r.patterns))
	for k, p := range r.patterns {
		res[k] = regexp.MustCompile(p)
	}
	expect := "no"
	for _, re := range res {
		if re.MatchString(r.text) {
			expect = "yes"
		}
	}
	text := r.text
	whether := measure(func() int {
		for _, re := range res {
			if re.MatchString(text) {
				return 1
			}
		}
		return 0
	})
	groups := measure(func() int {
		for _, re := range res {
			if m := re.FindStringSubmatch(text); m != nil {
				return len(m[0])
			}
		}
		return 0
	})
	positions := measure(func() int {
		for _, re := range res {
			if m := re.FindStringSubmatchIndex(text); m != nil {
				return m[1]
			}
		}
		return 0
	})
	fmt.Printf("| %s | %s | %s | %s | %s |\n", strings.ReplaceAll(r.label, "|", "\\|"), expect, show(whether), show(groups), show(positions))
}

// Bytes of heap a compiled pattern holds: 2,000 compiled and kept, the heap in use after a
// collection, before and after.
func held(pattern string) float64 {
	const copies = 2000
	keep := make([]*regexp.Regexp, 0, copies)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m0)
	for k := 0; k < copies; k++ {
		keep = append(keep, regexp.MustCompile(pattern))
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m1)
	bytes := float64(m1.HeapAlloc-m0.HeapAlloc) / copies
	runtime.KeepAlive(keep)
	return bytes
}

func compileTime(pattern string) float64 {
	best := 1e300
	for sample := 0; sample < 9; sample++ {
		const n = 200
		t0 := time.Now()
		for k := 0; k < n; k++ {
			sink += regexp.MustCompile(pattern).NumSubexp()
		}
		ns := float64(time.Since(t0).Nanoseconds()) / n
		if ns < best {
			best = ns
		}
	}
	return best / 1e3
}

func main() {
	image := `^/(\d)(-[\w-]+)?/.+\.jpg$`
	shop := []string{
		`^/(\d)(-[\w-]+)?/.+\.jpg$`,
		`^/(\d)(\d)(-[\w-]+)?/.+\.jpg$`,
		`^/(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$`,
		`^/(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$`,
		`^/(\d)(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$`,
		`^/(\d)(\d)(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$`,
		`^/(\d)(\d)(\d)(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$`,
		`^/(\d)(\d)(\d)(\d)(\d)(\d)(\d)(\d)(-[\w-]+)?/.+\.jpg$`,
		`^/c/([\w.-]+)/.+\.jpg$`,
		`^/c/(\d+)(-[\w.-]+)/.+\.jpg$`,
		`^/api/?(.*)$`,
	}
	longTail := "/1-large_default/" + strings.Repeat("x", 2000)
	blog := `^/blog/(\d{4})/(\d{2})/([^/]+)/?$`
	endings := `\.(?:css|js|png|jpg|gif|svg|woff2)$`
	anywhere := `(?:wp-login|xmlrpc)\.php`
	rows := []row{
		{"image rule, a product image", []string{image}, "/1-large_default/blue-shirt.jpg"},
		{"image rule, a page", []string{image}, "/index.php"},
		{"image rule, another ending", []string{image}, "/1-large_default/blue-shirt.png"},
		{"image rule, 2 KB image path", []string{image}, longTail + ".jpg"},
		{"image rule, 2 KB other path", []string{image}, longTail + ".png"},
		{"blog rule, a post", []string{blog}, "/blog/2026/12/hello-world/"},
		{"blog rule, a page", []string{blog}, "/products/blue-shirt"},
		{"endings, a script", []string{endings}, "/assets/build/app.min.js"},
		{"endings, a page", []string{endings}, "/products/blue-shirt"},
		{"anywhere in the path, absent", []string{anywhere}, "/products/category/blue-shirt-with-a-long-name/reviews"},
		{"anywhere in the path, present", []string{anywhere}, "/blog/wp-login.php"},
		{"eleven shop rules, a page", shop, "/index.php"},
		{"eleven shop rules, a product page", shop, "/men/1-hummingbird-printed-t-shirt.html"},
		{"eleven shop rules, a 1-digit image", shop, "/2-home_default/hummingbird-printed-t-shirt.jpg"},
		{"eleven shop rules, a 5-digit image", shop, "/12345-home_default/hummingbird-printed-t-shirt.jpg"},
		{"eleven shop rules, the API", shop, "/api/products/12"},
		{"(a|aa)*b, 28 a's", []string{`(a|aa)*b`}, strings.Repeat("a", 28)},
		{`(\w|-)*\.jpg, 2,000 a's`, []string{`(\w|-)*\.jpg`}, strings.Repeat("a", 2000)},
		{"^(a+)+$, 24 a's and a !", []string{`^(a+)+$`}, strings.Repeat("a", 24) + "!"},
	}
	fmt.Printf("%s, GOMAXPROCS %d\n\n", runtime.Version(), runtime.GOMAXPROCS(0))
	fmt.Println("| rule and text | matches | Go whether | Go groups (FindStringSubmatch) | Go groups, positions (FindStringSubmatchIndex) |")
	fmt.Println("|---|---|---|---|---|")
	for _, r := range rows {
		run(r)
	}

	load := []string{
		image, blog, endings, anywhere, `^/api/?(.*)$`,
		`(?i)^/(?:index|home|default)\.(?:php|html?)$`,
		`^/[a-z]{1,500}$`,
		`(?:a|b)*a(?:a|b){12}`,
		`(?:a|b)*a(?:a|b){15}`,
	}
	fmt.Println()
	fmt.Println("| pattern | bytes held | compiling |")
	fmt.Println("|---|---|---|")
	for _, p := range load {
		fmt.Printf("| `%s` | %.0f | %.1f us |\n", strings.ReplaceAll(p, "|", "\\|"), held(p), compileTime(p))
	}
	total := 0.0
	for _, p := range shop {
		total += held(p)
	}
	fmt.Printf("| the eleven shop rules, together | %.0f | - |\n", total)
}
