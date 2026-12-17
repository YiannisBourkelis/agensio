# Compiled list memory: isolated measurements, 2026-12-17 UTC

AMD Ryzen 9 9900X, 24 logical CPUs, Linux 6.12.121+deb13-amd64, Debian 13
(`agensio-devbox:regex`), GCC 14.2, C++20. Revision `031fba7d4e8b6c4bc7cdbc3af94e27f48bd991fa`,
existing Release build with hardening, HTTPARENA, TLS, auth, zlib, brotli and zstd on.
No source or build file written. The repository is read-only. All alternative objects,
fixtures and executables are discarded with the container.

The exact command from the repository root (`measure.py` is the Python block below,
supplied by absolute path on stdin; use the same build directory as at configure time):

```sh
docker run --rm -i --network none --user 1000:1000 --ulimit core=0 -v "$PWD":"$PWD":ro --tmpfs "$PWD/bench/tmp:exec,mode=1777" -w "$PWD" agensio-devbox:regex python3 -u - < measure.py
```

`stock`: unmodified build. `ref`: same measurement executable as `p`, `n`, `s`, `ns`
with no switches. `n`: skip an all-empty group-name vector. `s`: request a tight
forward vector. `b`: exact-width reverse table with reciprocal lookup, retaining
the padded build limits. `p`: simulate sharing with 32 recent handles, FIFO on
insertion, on this single loader with default options and no simultaneous compiles.
The process-local probe is **not** a proposed cache lifetime or general library API;
in particular do not use it for multiple option sets, threads or changing generations.
These probes measure storage, not a proposed policy for admitting larger rule lists.

The accounting probe reads the ten benchmark regexes, reporting held/used forward
and held/exact backward bytes. Joint partition refinement preserves the end-of-text
winning rule (including no winner), not just acceptance. Standalone rows are selected
verbatim from `--rewrite` (times in ns unless marked; build rows: rule and pattern
counts, build time and allocation count, engine, allocator, passes, scratch).
Server measurements reuse `bench/rewrite/tool.py`. `rules`: identical lists;
`own`: only the API pattern changes; `distinct`: all `from` paths under `/shopN/`;
`targets`: only the API replacement changes. Pss in KiB, two fresh starts each,
minus no rules. RSS: one unchanged reload without concurrent traffic, 2,000 `own`
sites, two workers. CPU: one worker, 32 `own` sites, same Host for every timed
request, two paths, three rotated rounds with a warm-up. Each line records raw
request count and server user + system CPU seconds (10 ms ticks). Socket errors
and non-2xx/3xx wrk results abort the study. No competing benchmarks launched.

## Probe output

```text
1 regex=4340 names=96 fwd=1216/798 back=1472/828
2 regex=4460 names=128 fwd=1216/836 back=1536/864
3 regex=4580 names=160 fwd=1216/874 back=1600/900
4 regex=4700 names=192 fwd=1216/912 back=1664/936
5 regex=4820 names=224 fwd=1216/950 back=1728/972
6 regex=4940 names=256 fwd=1216/988 back=1792/1008
7 regex=5060 names=288 fwd=1216/1026 back=1856/1044
8 regex=5180 names=320 fwd=1216/1064 back=1920/1080
9 regex=4208 names=64 fwd=1152/792 back=1472/782
10 regex=914 names=32 fwd=112/112 back=0/0
regex=43202 set=6952 count=50154 names=1760 fwd=10992/8352 back=15040/8414 differing live pairs=9
joint partitions=11 bytes=440
joint partitions=40 bytes=1600
joint partitions=86 bytes=3440
joint partitions=114 bytes=4560
joint partitions=124 bytes=4960
joint partitions=133 bytes=5320
joint partitions=142 bytes=5680
joint partitions=151 bytes=6040
joint partitions=152 bytes=6080
joint partitions=152 bytes=6080
back offset inverse: all 1..256 widths passed
checks ns
linre: all checks passed
all tests passed
rewrite suite: 58 passed, 0 failed
checks nsb
linre: all checks passed
all tests passed
rewrite suite: 58 passed, 0 failed
bench stock
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 32.8 | 111.1 | 132.0 |
| `/index.php` | `-` | 3.7 | 4.5 | 9.3 |
| `/index.php` | `-` | 2.2 | 2.9 | 20.2 |
| PrestaShop's ten | 10 | 10 | 624.0 us (8616 a) | 49.0 KB | 56.8 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 19.2 us (301 a) | 3.7 KB | 4.9 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 41.1 us (743 a) | 5.8 KB | 8.6 KB | 1 | 41.4 KB |
| the most patterns 256 KB holds | 40 | 40 | 3573.0 us (44528 a) | 248.5 KB | 280.2 KB | 1 | 89.9 KB |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.5 us | 24.5 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.5 us | 24.5 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 18.3 us | not asked | 18.3 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 36.6 us | not asked | 36.6 us |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 33.3 | 85.3 | 178.6 | 995.3 | 32 / 40 / 35 KB |
bench n
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 32.8 | 112.2 | 140.2 |
| `/index.php` | `-` | 3.7 | 4.5 | 9.6 |
| `/index.php` | `-` | 2.1 | 2.9 | 20.1 |
| PrestaShop's ten | 10 | 10 | 637.4 us (8606 a) | 49.0 KB | 55.0 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 19.3 us (299 a) | 3.7 KB | 4.8 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 42.9 us (739 a) | 5.8 KB | 8.4 KB | 1 | 41.4 KB |
| the most patterns 256 KB holds | 40 | 40 | 3615.7 us (44488 a) | 248.5 KB | 273.0 KB | 1 | 89.9 KB |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.5 us | 24.9 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.5 us | 24.6 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 18.3 us | not asked | 18.3 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 36.6 us | not asked | 36.7 us |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 33.3 | 84.4 | 183.1 | 991.4 | 32 / 40 / 35 KB |
bench s
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 32.8 | 110.6 | 138.1 |
| `/index.php` | `-` | 3.7 | 4.5 | 9.4 |
| `/index.php` | `-` | 2.1 | 2.9 | 20.3 |
| PrestaShop's ten | 10 | 10 | 644.9 us (8625 a) | 46.4 KB | 54.2 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 20.3 us (303 a) | 3.2 KB | 4.5 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 43.9 us (746 a) | 5.6 KB | 8.4 KB | 1 | 41.4 KB |
| the most patterns 256 KB holds | 40 | 40 | 3619.4 us (44564 a) | 233.9 KB | 265.7 KB | 1 | 89.9 KB |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.6 us | 24.6 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.5 us | 24.5 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 18.3 us | not asked | 18.3 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 36.6 us | not asked | 36.6 us |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 33.2 | 85.1 | 178.1 | 994.1 | 32 / 40 / 35 KB |
bench ns
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 35.3 | 110.6 | 136.9 |
| `/index.php` | `-` | 3.7 | 4.7 | 9.3 |
| `/index.php` | `-` | 2.1 | 2.9 | 20.2 |
| PrestaShop's ten | 10 | 10 | 632.8 us (8615 a) | 46.4 KB | 52.4 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 19.2 us (301 a) | 3.2 KB | 4.4 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 42.3 us (742 a) | 5.6 KB | 8.2 KB | 1 | 41.4 KB |
| the most patterns 256 KB holds | 40 | 40 | 3621.2 us (44524 a) | 233.9 KB | 258.4 KB | 1 | 89.9 KB |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.6 us | 24.6 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.6 us | 24.6 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 18.3 us | not asked | 18.3 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 36.6 us | not asked | 36.7 us |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 33.2 | 83.9 | 180.8 | 1014.4 | 32 / 40 / 35 KB |
bench nsb
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | `/img/p/2/2-home_default.jpg` | 32.8 | 112.0 | 135.2 |
| `/index.php` | `-` | 4.0 | 4.9 | 9.5 |
| `/index.php` | `-` | 2.3 | 2.9 | 20.1 |
| PrestaShop's ten | 10 | 10 | 630.8 us (8615 a) | 39.9 KB | 45.9 KB | 1 | 88.1 KB |
| Magento's two | 2 | 2 | 19.3 us (301 a) | 3.2 KB | 4.4 KB | 1 | 41.1 KB |
| DokuWiki's six | 6 | 4 | 40.9 us (742 a) | 5.6 KB | 8.2 KB | 1 | 41.4 KB |
| the most patterns 256 KB holds | 40 | 40 | 3603.1 us (44524 a) | 211.1 KB | 235.6 KB | 1 | 89.9 KB |
| the ten: `/2-home_default/{16363 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.5 us | 24.6 us |
| the ten: `/2-home_default/{16364 x a}.jpg` | `/img/p/2/2-home_default.jpg` | 18.3 us | 24.5 us | 24.6 us |
| the ten: `/2-home_default/{16365 x a}.jpg` | `414` | 18.3 us | not asked | 18.3 us |
| the ten: `/2-home_default/{32748 x a}.jpg` | `414` | 36.7 us | not asked | 36.7 us |
| `/2-home_default/hummingbird-printed-t-shirt.jpg` | 47 | yes | 33.2 | 83.4 | 179.3 | 979.6 | 32 / 40 / 35 KB |
round variant mode Pss_KiB first_answer_s
1 plain stock 27974 0.032
1 plain p 28112 0.031
1 plain nsb 28188 0.031
1 plain pnsb 28162 0.031
1 rules stock 36544 0.062
1 rules p 36842 0.062
1 rules nsb 36820 0.062
1 rules pnsb 36658 0.062
1 own stock 97370 0.744
1 own n 95656 0.739
1 own s 94890 0.739
1 own ns 92952 0.739
1 own p 54932 0.295
1 own nsb 86346 0.752
1 own pnsb 54338 0.294
1 distinct stock 116356 1.077
1 distinct n 114694 1.054
1 distinct s 110638 1.054
1 distinct ns 108640 1.044
1 distinct p 116416 1.056
1 distinct nsb 103500 1.048
1 distinct pnsb 103502 1.053
1 targets stock 96118 0.711
1 targets p 50924 0.245
1 targets nsb 85486 0.731
1 targets pnsb 50764 0.244
2 plain pnsb 28196 0.031
2 plain nsb 28100 0.031
2 plain p 28136 0.031
2 plain stock 28008 0.041
2 rules pnsb 36778 0.061
2 rules nsb 36740 0.061
2 rules p 36744 0.062
2 rules stock 36744 0.061
2 own pnsb 54356 0.294
2 own nsb 86444 0.749
2 own p 54916 0.295
2 own ns 92956 0.739
2 own s 94886 0.729
2 own n 95740 0.739
2 own stock 97560 0.739
2 distinct pnsb 103556 1.062
2 distinct nsb 103504 1.052
2 distinct p 116476 1.051
2 distinct ns 108594 1.042
2 distinct s 110464 1.051
2 distinct n 114516 1.056
2 distinct stock 116256 1.06
2 targets pnsb 50696 0.245
2 targets nsb 85384 0.719
2 targets p 50710 0.243
2 targets stock 96268 0.728
Pss delta per site vs plain (KiB, two starts; n/s/ns use stock plain)
rules stock 8.653
rules p 8.669
rules nsb 8.636
rules pnsb 8.539
own stock 69.474
own n 67.707
own s 66.897
own ns 64.963
own p 26.8
own nsb 58.251
own pnsb 26.168
distinct stock 88.315
distinct n 86.614
distinct s 82.56
distinct ns 80.626
distinct p 88.322
distinct nsb 75.358
distinct pnsb 75.35
targets stock 68.202
targets p 22.693
targets nsb 57.291
targets pnsb 22.551
mode startup_s RSS_MiB reload_s peak_MiB after_MiB
stock 1.509 176.7 0.543 219.9 208.0
p 0.607 93.5 0.554 136.9 124.5
nsb 1.509 155.5 0.529 199.0 186.7
pnsb 0.618 92.6 0.544 135.8 123.6
round mode path requests CPU_s us/req
1 stock /sub/index.html 1882263 5.1 2.7095
1 stock /2-small_default/shirt.jpg 1749300 5.1 2.9155
1 ref /sub/index.html 1860828 5.1 2.7407
1 ref /2-small_default/shirt.jpg 1745239 5.09 2.9165
1 p /sub/index.html 1886614 5.11 2.7086
1 p /2-small_default/shirt.jpg 1758487 5.09 2.8945
1 ns /sub/index.html 1886436 5.1 2.7035
1 ns /2-small_default/shirt.jpg 1756886 5.09 2.8972
1 nsb /sub/index.html 1894897 5.1 2.6914
1 nsb /2-small_default/shirt.jpg 1738634 5.09 2.9276
1 pnsb /sub/index.html 1865899 5.1 2.7333
1 pnsb /2-small_default/shirt.jpg 1764005 5.1 2.8911
2 p /2-small_default/shirt.jpg 1728245 5.09 2.9452
2 p /sub/index.html 1864690 5.1 2.735
2 ns /2-small_default/shirt.jpg 1739915 5.1 2.9312
2 ns /sub/index.html 1871062 5.09 2.7204
2 nsb /2-small_default/shirt.jpg 1743319 5.1 2.9255
2 nsb /sub/index.html 1888492 5.1 2.7006
2 pnsb /2-small_default/shirt.jpg 1759483 5.1 2.8986
2 pnsb /sub/index.html 1854288 5.1 2.7504
2 stock /2-small_default/shirt.jpg 1758180 5.1 2.9007
2 stock /sub/index.html 1884097 5.1 2.7069
2 ref /2-small_default/shirt.jpg 1739849 5.1 2.9313
2 ref /sub/index.html 1879558 5.1 2.7134
3 nsb /sub/index.html 1890463 5.1 2.6978
3 nsb /2-small_default/shirt.jpg 1768752 5.09 2.8777
3 pnsb /sub/index.html 1869958 5.1 2.7273
3 pnsb /2-small_default/shirt.jpg 1756058 5.09 2.8985
3 stock /sub/index.html 1914471 5.1 2.6639
3 stock /2-small_default/shirt.jpg 1762653 5.09 2.8877
3 ref /sub/index.html 1880211 5.1 2.7125
3 ref /2-small_default/shirt.jpg 1758966 5.1 2.8994
3 p /sub/index.html 1886423 5.1 2.7035
3 p /2-small_default/shirt.jpg 1753900 5.1 2.9078
3 ns /sub/index.html 1888754 5.11 2.7055
3 ns /2-small_default/shirt.jpg 1751146 5.1 2.9124
median stock /sub/index.html 2.7069
median stock /2-small_default/shirt.jpg 2.9007
median ref /sub/index.html 2.7134
median ref /2-small_default/shirt.jpg 2.9165
median p /sub/index.html 2.7086
median p /2-small_default/shirt.jpg 2.9078
median ns /sub/index.html 2.7055
median ns /2-small_default/shirt.jpg 2.9124
median nsb /sub/index.html 2.6978
median nsb /2-small_default/shirt.jpg 2.9255
median pnsb /sub/index.html 2.7333
median pnsb /2-small_default/shirt.jpg 2.8985
```

## Reproduction driver (measurement only)

```python
import os, runpy, subprocess as sp, sys, time, re, itertools, http.client, signal, statistics
from pathlib import Path
tool = runpy.run_path("bench/rewrite/tool.py")
src = Path("lib/linre/linre.cpp").read_text()
cc = "g++ -std=c++20 -O3 -DNDEBUG -fPIC -D_FORTIFY_SOURCE=2 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -ftrivial-auto-var-init=zero -Ilib/linre -w".split()
def build(code, output, obj=False):
    sp.run(cc + (["-c"] if obj else []) + ["-x", "c++", "-", "-o", output], input=code, text=True, check=True)
def sub(s,a,b):
    assert s.count(a)==1, a
    return s.replace(a,b)
def probe():
    pats = ",\n".join('R"rule('+p+')rule"' for p,t in tool["agensio_rules"]())
    build('''#include <bits/stdc++.h>
#define private public
#include "linre.cpp"
#undef private
using namespace linre;
int main(){
    std::vector<Regex> list;
    size_t names=0, held=0, used=0, back=0, exact=0, total=0, start_diff=0;
    for (auto p: {''' + pats + '''}) {
        Regex r; Error e;
        if(!Regex::compile(p,{},r,e)) return 1;
        const auto& m=*r.impl_;
        for(auto& n:m.names) if(!n.empty()) return 2;
        names+=m.names.capacity()*sizeof(std::string);
        held+=2*m.table.capacity(); used+=2*m.table.size();
        back+=2*m.back.capacity(); exact+=2*(m.back.size()>>m.back_shift)*(m.stride-1);
        for(size_t k=0;k<m.live.size();k+=2*m.live_words)
            if(!std::equal(m.live.begin()+k,m.live.begin()+k+m.live_words,m.live.begin()+k+m.live_words)) ++start_diff;
        total+=r.memory();
        std::cout<<list.size()+1<<" regex="<<r.memory()<<" names="<<m.names.capacity()*sizeof(std::string)
                 <<" fwd="<<2*m.table.capacity()<<"/"<<2*m.table.size()<<" back="<<2*m.back.capacity()
                 <<"/"<<2*(m.back.size()>>m.back_shift)*(m.stride-1)<<"\\n";
        list.push_back(r);
    }
    auto set=Set::join(list,{});
    std::cout<<"regex="<<total<<" set="<<set.memory()<<" count="<<total+set.memory()<<" names="<<names
             <<" fwd="<<held<<"/"<<used<<" back="<<back<<"/"<<exact<<" differing live pairs="<<start_diff<<"\\n";
    const auto& p=set.impl_->parts.at(0);
    std::vector<int> group(p.states);
    for(;;){
        std::map<std::vector<int>,int> ids;
        auto next=group;
        for(size_t i=0;i<p.states;++i){
            std::vector<int> key{group[i],p.table[(i+1)*p.stride-1]};
            for(size_t c=0;c+1<p.stride;++c)
                key.push_back(group[p.table[i*p.stride+c]/p.stride]);
            next[i]=ids.emplace(key,ids.size()).first->second;
        }
        std::cout<<"joint partitions="<<ids.size()<<" bytes="<<2*p.stride*ids.size()<<"\\n";
        if(next==group) break;
        group=next;
    }
    for(unsigned c=1;c<=256;++c)
        for(unsigned off=0;off<65536;off+=c)
            if(((off*((65536+c-1)/c))>>16)!=off/c) return 3;
    std::cout<<"back offset inverse: all 1..256 widths passed\\n";
}''',"/tmp/probe")
    sp.run(["/tmp/probe"],check=True)

# Compile only in the disposable container, from stdin. Fixture: one loader, default options only.
def binaries():
    s = "#include <cstdlib>\n"+src
    s = sub(s,"    Tree tree;\n    if (!Reader",'''    const std::string_view mode = std::getenv("STUDY");
    static Regex recent[32]; static unsigned hand=0;
    if (mode.find('p')!=mode.npos)
        for(const auto& r:recent)
            if (r.valid() && r.pattern()==pattern) { out=r; return true; }
    Tree tree;
    if (!Reader''')
    s = sub(s,"impl->names = tree.names;",'''if(mode.find('n')==mode.npos ||
        std::any_of(tree.names.begin(),tree.names.end(),[](const auto& name){return !name.empty();}))
        impl->names = tree.names;''')
    s = sub(s,"    out.impl_ = std::move(impl);\n    return true;",'''    if(mode.find('s')!=mode.npos) impl->table.shrink_to_fit();
    out.impl_ = std::move(impl);
    if(mode.find('p')!=mode.npos) recent[hand++%32]=out;
    return true;''')
    for name in ("fixed","narrow"):
        if name=="narrow":
            # Retain the original padded feasibility and work checks.
            s=sub(s,"m_.back.size() + (std::size_t{1} << shift)","m_.back.size() + classes")
            s=sub(s,"(std::size_t{row} << shift) + c","std::size_t{row} * classes + c")
            s=sub(s,"it->second << shift","it->second * classes")
            s=sub(s,"m_.back_shift = shift;","m_.back_shift = (65536u + classes - 1) / classes;")
            s=sub(s,"(std::size_t{rows[pos]} >> m.back_shift)","((u32{rows[pos]} * m.back_shift) >> 16)")
        obj="/tmp/"+name+".o"
        build(s,obj,True)
        for target,main in [("agensio","src/main"),("agensio_bench_regex","tests/bench_regex"),("agensio_tests","tests/tests")]:
            sp.run(["g++","-Wl,-z,relro,-z,now","-pie",f"build/CMakeFiles/{target}.dir/{main}.cpp.o",obj,
                    "build/libagensio_core.a","-lssl","-lcrypto","-lz","-lzstd","-lbrotlienc","-lbrotlidec","-lcrypt","-o",f"/tmp/{name}-{target}"],check=True)
        sp.run(["g++","build/lib/linre/CMakeFiles/linre_tests.dir/tests/unit.cpp.o",obj,"-o",f"/tmp/{name}-unit"],check=True)
def run(args,env,lines=None):
    p=sp.run(["taskset","-c","7"]+args,env=env,text=True,stdout=sp.PIPE,stderr=sp.STDOUT)
    if p.returncode: print(p.stdout[-1800:]); p.check_returncode()
    print("\n".join(p.stdout.splitlines()[-lines:]) if lines else p.stdout)
def exe(mode,kind="agensio"):
    return ("build/" if mode=="stock" else "/tmp/narrow-" if "b" in mode else "/tmp/fixed-")+kind
def check():
    for mode in ("ns","nsb"):
        env=dict(os.environ,STUDY=mode)
        print("checks",mode)
        run([exe(mode,"unit")],env,1)
        run([exe(mode,"agensio_tests")],env,1)
        run(["tests/rewrite.sh",exe(mode)],env,1)
    for mode in ("stock","n","s","ns","nsb"):
        print("bench",mode)
        p=sp.run(["taskset","-c","7",exe(mode,"agensio_bench_regex"),"--rewrite"],env=dict(os.environ,STUDY=mode),text=True,stdout=sp.PIPE,check=True)
        for line in p.stdout.splitlines():
            if line.startswith(("| PrestaShop's ten","| `/2-home_default/hummingbird-printed-t-shirt.jpg`","| `/index.php`","| `the ten: ","| the ten: ","| Magento's two","| DokuWiki's six","| the most patterns")): print(line)

root=Path("/tmp/shop")
miss,hit="/sub/index.html","/2-small_default/shirt.jpg"
files={miss:"/sub/index.html",hit:"/img/p/2/2-small_default.jpg"}
def fixtures():
    (root/"run").mkdir(parents=True)
    for i,file in enumerate(files.values()):
        path=root/("www"+file)
        path.parent.mkdir(parents=True)
        path.write_bytes(bytes([65+i])*1024)
        os.utime(path,(1000000000,1000000000))
def config(variant,count,workers):
    text=tool["agensio"](root,18601,count,variant!="plain",variant=="own")
    if variant in ["distinct","targets"]:
        sites=text.split("[[site]]")
        for i in range(1,len(sites)):
            if variant=="distinct": sites[i]=sites[i].replace("from = '^/",f"from = '^/shop{i}/")
            else: sites[i]=sites[i].replace('to = "/webservice/',f'to = "/webservice{i}/')
        text="[[site]]".join(sites)
    (root/"server.toml").write_text(text.replace("workers = 1",f"workers = {workers}"))
def answer(host,p,variant):
    c=http.client.HTTPConnection("127.0.0.1",18601,timeout=5)
    c.request("GET",(f"/shop{host}" if variant=="distinct" and p==hit else "")+p,headers={"Host":f"shop{host}.test"})
    r=c.getresponse()
    assert r.status==200 and r.read()==(root/("www"+files[p])).read_bytes(), (variant,host,p,r.status)
    c.close()
def server(mode,variant,count,workers,job):
    config(variant,count,workers)
    log=root/"run/agensio-error.log"
    log.write_text("")
    start=time.monotonic()
    with sp.Popen(["taskset","-c","7" if workers==1 else "7,8",exe(mode),"-c",str(root/"server.toml")],
                  env=dict(os.environ,STUDY=mode),stdout=sp.DEVNULL) as p:
        try:
            while True:
                try: answer(1,miss,variant); break
                except ConnectionRefusedError:
                    if p.poll()!=None or time.monotonic()-start>20: print(log.read_text()[-800:]); raise
                    time.sleep(.01)
            elapsed=time.monotonic()-start
            answer(count,miss if variant=="plain" else hit,variant)
            job(p,elapsed,log)
        finally:
            p.terminate()
            p.wait(timeout=10)
def memory():
    print("round variant mode Pss_KiB first_answer_s")
    data={}
    for j in range(2):
        for v in ("plain","rules","own","distinct","targets"):
            modes=["stock","p","nsb","pnsb"] if v in ("plain","rules","targets") else ["stock","n","s","ns","p","nsb","pnsb"]
            for m in (modes if j==0 else modes[::-1]):
                def measure(p,t,log):
                    time.sleep(.1)
                    k=tool["pss"](p.pid)
                    assert k>0
                    data.setdefault((v,m),[]).append(k)
                    print(j+1,v,m,k,round(t,3))
                server(m,v,1000,1,measure)
    print("Pss delta per site vs plain (KiB, two starts; n/s/ns use stock plain)")
    for (v,m),k in data.items():
        if v!="plain": print(v,m,round((sum(k)-sum(data.get(("plain",m),data["plain","stock"])))/2000,3))
def reloads():
    print("mode startup_s RSS_MiB reload_s peak_MiB after_MiB")
    for m in ("stock","p","nsb","pnsb"):
        def measure(p,t,log):
            def rss(field):
                return round(int(re.search(field+r":\s+(\d+)",Path(f"/proc/{p.pid}/status").read_text()).group(1))/1024,1)
            time.sleep(1)
            before=rss("VmRSS")
            Path(f"/proc/{p.pid}/clear_refs").write_text("5")
            start=time.monotonic()
            p.send_signal(signal.SIGHUP)
            while " reloaded " not in log.read_text():
                if time.monotonic()-start>12: raise RuntimeError(log.read_text()[-400:])
                time.sleep(.005)
            d=time.monotonic()-start
            time.sleep(1)
            answer(2000,hit,"own")
            print(m,round(t,3),before,round(d,3),rss("VmHWM"),rss("VmRSS"))
        server(m,"own",2000,2,measure)
def cpu():
    print("round mode path requests CPU_s us/req")
    rows={}
    order=["stock","ref","p","ns","nsb","pnsb"]
    for j in range(3):
        for m in order[j*2:]+order[:j*2]:
            def measure(p,t,log):
                def wrk(path,seconds):
                    out=sp.check_output(["taskset","-c","6,8,9,10","wrk","-t4","-c64",f"-d{seconds}s","-H","Host: shop32.test","http://127.0.0.1:18601"+path],text=True,stderr=sp.STDOUT)
                    if "Non-2xx" in out or "Socket errors" in out: raise RuntimeError(out)
                    return int(re.search(r"(\d+) requests in",out).group(1))
                wrk(hit,1)
                for path in ([miss,hit] if j!=1 else [hit,miss]):
                    a=tool["cpu"](p.pid)
                    n=wrk(path,5)
                    elapsed=tool["cpu"](p.pid)-a
                    value=elapsed*1e6/n
                    rows.setdefault((m,path),[]).append(value)
                    print(j+1,m,path,n,round(elapsed,2),round(value,4))
            server(m,"own",32,1,measure)
    for k,values in rows.items(): print("median",*k,round(statistics.median(values),4))
fixtures()
probe()
binaries()
check()
memory()
reloads()
cpu()
```
