#include "config.hpp"
#include "compress.hpp"
#include "mime.hpp"

#include "control/reference.hpp"

#include "core/access.hpp"
#include "core/compress_exclude.hpp"
#include "core/log_exclude.hpp"
#include "core/redirect.hpp"
#include "core/refuse.hpp"
#include "core/rewrite.hpp"
#include "core/private_cache.hpp"
#include "core/cpus.hpp"
#include "handlers/httparena.hpp"

#include "handlers/fastcgi.hpp"
#include "handlers/static.hpp"
#include "file.hpp"
#include "net/free_bind.hpp"
#include "path.hpp"
#include "services/php_runtimes.hpp"
#include "services/pools.hpp"
#include "services/root_commands.hpp"
#include "services/root_paths.hpp"
#include "services/tasks.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <atomic>
#include <bitset>
#include <map>
#include <fstream>
#include <optional>
#include <ostream>
#include <sstream>
#include <set>
#include <cctype>
#include <ctime>
#include <charconv>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include <toml.hpp>
#ifndef _WIN32
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#ifndef _WIN32
#include <sys/socket.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#endif
#endif
#endif

namespace agensio {

bool loopback_listen(std::string_view listen) {
    std::string host, port;
    if (!split_listen(listen, host, port)) host = std::string(listen);
    if (host == "localhost") return true;
    asio::error_code ec;
    asio::ip::address a = asio::ip::make_address(host, ec);
    if (ec) return false;
    if (a.is_v6() && a.to_v6().is_v4_mapped()) a = asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
    return a.is_loopback();
}

std::string display_listen(std::string_view listen) {
    const std::size_t colon = listen.rfind(':');
    if (colon == std::string_view::npos || listen.front() == '[' || listen.substr(0, colon).find(':') == std::string_view::npos) return std::string(listen);
    return "[" + std::string(listen.substr(0, colon)) + "]" + std::string(listen.substr(colon));
}

namespace fs = std::filesystem;

std::size_t parse_size(std::string_view text) {
    std::size_t i = 0;
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])))
        ++i;
    std::size_t start = i;
    while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i])))
        ++i;
    if (start == i) throw std::invalid_argument("size must start with a number: '" + std::string(text) + "'");
    std::uint64_t value = 0;
    auto [ptr, ec] = std::from_chars(text.data() + start, text.data() + i, value);
    // Too large is std::out_of_range, any other refusal std::invalid_argument: a setting names the one
    // too large as such (control/settings.cpp; "not a size" until 0.1.0-alpha.150).
    if (ec == std::errc::result_out_of_range) throw std::out_of_range("size too large: '" + std::string(text) + "'");
    if (ec != std::errc()) throw std::invalid_argument("bad size: '" + std::string(text) + "'");
    std::string unit;
    for (; i < text.size(); ++i) {
        char c = text[i];
        if (!std::isspace(static_cast<unsigned char>(c)))
            unit += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    std::uint64_t mult = 1;
    if (unit.empty() || unit == "b") mult = 1;
    else if (unit == "k" || unit == "kb" || unit == "kib") mult = 1024;
    else if (unit == "m" || unit == "mb" || unit == "mib") mult = 1024ull * 1024;
    else if (unit == "g" || unit == "gb" || unit == "gib") mult = 1024ull * 1024 * 1024;
    else throw std::invalid_argument("unknown size unit '" + unit + "' in '" + std::string(text) + "'");
    // Past 2^64 bytes the product wrapped: 2^34 + 1 GB read as 1 GB (until 0.1.0-alpha.149).
    if (value > UINT64_MAX / mult) throw std::out_of_range("size too large: '" + std::string(text) + "'");
    return static_cast<std::size_t>(value * mult);
}

std::string php_size(std::size_t bytes) {
    constexpr std::size_t mb = 1024 * 1024;
    return bytes % mb == 0 ? std::to_string(bytes / mb) + "M" : std::to_string(bytes);
}

namespace {

std::string to_lower(std::string s) {
    for (auto& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

[[noreturn]] void fail(const std::string& msg) {
    throw std::runtime_error(msg);
}

constexpr const char* kAgensioOrigin = "agensio";  // LocationConfig::origin of a location nobody wrote (deny_other_php)

// A load error about one location, with where the location came from ("root:<file>" for a root additions
// file's), so the loader can name that file as the one to correct (Config::HeldBack::additions).
struct LocationError : std::runtime_error {
    std::string origin;
    LocationError(std::string from, const std::string& what) : std::runtime_error(what), origin(std::move(from)) {}
};

// Edits between two short words (Levenshtein), for "did you mean".
std::size_t edit_distance(std::string_view a, std::string_view b) {
    std::vector<std::size_t> row(b.size() + 1);
    for (std::size_t j = 0; j <= b.size(); ++j) row[j] = j;
    for (std::size_t i = 1; i <= a.size(); ++i) {
        std::size_t diag = row[0];
        row[0] = i;
        for (std::size_t j = 1; j <= b.size(); ++j) {
            const std::size_t up = row[j];
            row[j] = std::min({row[j] + 1, row[j - 1] + 1, diag + (a[i - 1] == b[j - 1] ? 0 : 1)});
            diag = up;
        }
    }
    return row[b.size()];
}

// A value is one line of text: no key and no value holds a control character, a tab apart. What a site file says is
// written into files other programs read as root, a fail2ban jail, a php-fpm pool, a systemd unit, where a line break begins
// a line of its own (docs/security-findings.md K11). Asked of the file as it was parsed, so of every key there is and of the
// next one.
void check_one_line(const toml::table& file, const std::string& label) {
    const auto odd = [](std::string_view v) {
        return std::any_of(v.begin(), v.end(), [](char c) { return (static_cast<unsigned char>(c) < 0x20 && c != '\t') || c == 0x7f; });
    };
    std::vector<std::pair<const toml::node*, std::string_view>> todo{{&file, {}}};
    while (!todo.empty()) {
        const auto [node, key] = todo.back();
        todo.pop_back();
        if (const auto* v = node->as_string(); v && odd(v->get()))
            fail(label + ":" + std::to_string(v->source().begin.line) + ": '" + std::string(key) +
                 "' holds a line break or another control character, which no value of a configuration does");
        if (const auto* list = node->as_array())
            for (const auto& each : *list) todo.emplace_back(&each, key);
        if (const auto* table = node->as_table())
            for (const auto& [k, each] : *table) {
                if (odd(k.str())) fail(label + ":" + std::to_string(k.source().begin.line) + ": a key's name holds a line break or another control character");
                todo.emplace_back(&each, k.str());
            }
    }
}

// Unknown keys are refused (2026-10-09, the cookbook's finding): a key that no row of the
// reference table (control/reference.cpp) gives one of `tables`, and that is not in `extra`
// (a sub-table's name), stops the load with the nearest key and the table's keys. Before,
// most tables ignored it: `refsue = ["/vendor/"]` loaded and refused nothing, a misspelt
// `include` dropped every site file. The reference is the one list of keys: the loader, the
// reference document (docs/keys.md), `agensio ctl reference` and the MCP tool read it.
void check_keys(const toml::table& t, std::initializer_list<std::string_view> tables, std::initializer_list<std::string_view> extra,
                const std::string& where, std::string_view hint = {}) {
    static const auto by_table = [] {
        std::unordered_map<std::string_view, std::vector<std::string_view>> m;
        for (const auto& d : control::key_defs()) m[d.table].push_back(d.key);
        return m;
    }();
    std::vector<std::string_view> keys(extra);
    for (const auto table : tables)
        if (const auto it = by_table.find(table); it != by_table.end()) keys.insert(keys.end(), it->second.begin(), it->second.end());
    for (const auto& [k, v] : t) {
        const std::string_view key = k.str();
        if (std::find(keys.begin(), keys.end(), key) != keys.end()) continue;
        std::string msg = where + ": unknown key '" + std::string(key) + "'";
        if (const std::string nearest = nearest_name(key, keys); !nearest.empty()) msg += " (did you mean '" + nearest + "'?)";
        if (!hint.empty()) msg += "; " + std::string(hint);
        const auto names = [&](std::string_view table) {
            const auto it = by_table.find(table);
            return it != by_table.end() && std::find(it->second.begin(), it->second.end(), key) != it->second.end();
        };
        // In a location a key of the site is the site's, never the file's top: there `php` is root's
        // [php] runtimes, and a root additions file has no top (the alpha.139 report, F2).
        const bool location = std::find(tables.begin(), tables.end(), "[[site.location]]") != tables.end();
        if (location && names("[[site]]"))
            msg += "; '" + std::string(key) + "' is a key of the site, not of a location: in a site file it goes in the [[site]] table, above "
                   "its first [[site.location]] (TOML gives a key to the table above it); a managed site's are set by site_update, not by its "
                   "root additions file";
        else if (!location && std::find(tables.begin(), tables.end(), "top level") == tables.end() && names("top level"))
            msg += "; '" + std::string(key) + "' is a top-level key: put it above the first [table] header (TOML gives a key to the table above it)";
        msg += "; the keys here are";
        bool first = true;
        for (const std::string_view k : keys) {
#ifndef AGENSIO_HTTPARENA
            if (k == "httparena") continue;  // the benchmark handler's table: this build refuses it
#endif
            msg += (first ? " " : ", ") + std::string(k);
            first = false;
        }
        fail(msg + " (docs/keys.md, agensio ctl reference)");
    }
}

std::size_t size_node(const toml::node_view<const toml::node>& n, std::size_t fallback, const char* what) {
    if (!n) return fallback;
    if (auto v = n.value<std::int64_t>()) {
        if (*v < 0) fail(std::string(what) + " must not be negative");
        return static_cast<std::size_t>(*v);
    }
    if (auto s = n.value<std::string>()) {
        try {
            return parse_size(*s);
        } catch (const std::exception& e) { fail(std::string(what) + ": " + e.what()); }
    }
    fail(std::string(what) + " must be an integer or a size string like \"4MB\"");
}

std::vector<std::string> string_list(const toml::node_view<const toml::node>& n, const char* what) {
    std::vector<std::string> out;
    if (!n) return out;
    if (auto s = n.value<std::string>()) {
        out.push_back(*s);
        return out;
    }
    if (auto arr = n.as_array()) {
        for (auto& e : *arr) {
            if (auto s = e.value<std::string>()) out.push_back(*s);
            else fail(std::string(what) + " must contain only strings");
        }
        return out;
    }
    fail(std::string(what) + " must be a string or an array of strings");
}

}  // namespace

// Normalises a listen address to its one stored spelling, "host:port" with an IPv6 host in brackets
// ("[::]:443"), so status, the error log, the managed spec and every comparison use the same text
// (2026-11-03, the alpha.119 IPv6 report: ":::443" was printed and compared against "[::]:443").
// Accepts "8080", ":8080", "0.0.0.0:8080", "[::]:8080", "::1:8080", "127.0.0.1:8080".
std::string normalise_listen(const std::string& in) {
    std::string s = in;
    auto colon = s.rfind(':');
    std::string host, port;
    if (colon == std::string::npos) {
        host = "0.0.0.0";
        port = s;
    } else {
        host = s.substr(0, colon);
        port = s.substr(colon + 1);
        if (host.empty()) host = "0.0.0.0";
        if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    }
    if (port.empty() || !std::all_of(port.begin(), port.end(), [](unsigned char c) { return std::isdigit(c); }))
        fail("listen address '" + in + "' has no valid port");
    int p = std::stoi(port);
    if (p < 1 || p > 65535) fail("listen address '" + in + "' port out of range");
    // An IP address as the stack prints it ("::0" is "::", "0.0.0.0" stays). A name was kept as written
    // until 2026-11-03, and the start refused it (parse_endpoint binds an address, never a name), so
    // -t said OK to a file the restart could not serve (the alpha.123 report): refused here.
    asio::error_code ec;
    const asio::ip::address a = asio::ip::make_address(host, ec);
    if (ec)
        fail("listen address '" + in + "': the host must be an IP address (0.0.0.0:80, [::]:443, 203.0.113.5:443, [2001:db8::1]:443), one address per entry of the list");
    host = a.to_string();
    if (host.find(':') != std::string::npos) host = "[" + host + "]";
    return host + ":" + std::to_string(p);
}

Ipv6Facts probe_ipv6() {
    Ipv6Facts f;
#ifndef _WIN32
    const int s = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0) {
        f.available = false;
        f.dual_stack = false;
        return f;
    }
    ::close(s);
#ifdef __linux__
    if (std::ifstream in("/proc/sys/net/ipv6/bindv6only"); in) {
        int v = 0;
        in >> v;
        f.dual_stack = v == 0;
    }
#endif
#endif
    return f;
}

namespace {
std::optional<Ipv6Facts> g_ipv6_facts;  // the tests' override
}

void set_ipv6_facts(std::optional<Ipv6Facts> facts) { g_ipv6_facts = facts; }

std::set<std::string> default_route_interfaces(std::istream& route) {
    std::set<std::string> out;
    std::string line;
    std::getline(route, line);  // the header
    while (std::getline(route, line)) {
        std::istringstream fields(line);
        std::string iface, destination, gateway, flags;
        if (!(fields >> iface >> destination >> gateway >> flags)) continue;
        unsigned long f = 0;
        try {
            f = std::stoul(flags, nullptr, 16);
        } catch (...) {
            continue;
        }
        if (destination == "00000000" && (f & 1u)) out.insert(iface);  // RTF_UP
    }
    return out;
}

std::set<std::string> default_route6_interfaces(std::istream& route) {
    std::set<std::string> out;
    std::string line;
    while (std::getline(route, line)) {
        std::istringstream fields(line);
        std::string destination, plen, source, splen, next_hop, metric, refcnt, use, flags, iface;
        if (!(fields >> destination >> plen >> source >> splen >> next_hop >> metric >> refcnt >> use >> flags >> iface)) continue;
        unsigned long f = 0;
        try {
            f = std::stoul(flags, nullptr, 16);
        } catch (...) {
            continue;
        }
        if (destination == std::string(32, '0') && plen == "00" && (f & 0x0001u) && !(f & 0x0200u) && iface != "lo") out.insert(iface);  // RTF_UP, not RTF_REJECT
    }
    return out;
}

HostAddresses probe_host_addresses() {
    HostAddresses h;
#ifndef _WIN32
    std::set<std::string> routed;
#ifdef __linux__
    if (std::ifstream route("/proc/net/route"); route) routed = default_route_interfaces(route);
#endif
    h.routed = !routed.empty();
    std::set<std::string> routed6;
#ifdef __linux__
    if (std::ifstream route6("/proc/net/ipv6_route"); route6) routed6 = default_route6_interfaces(route6);
#endif
    h.routed6 = !routed6.empty();
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) return h;
    for (const ifaddrs* i = list; i; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET6 && (i->ifa_flags & IFF_UP)) {
            if (!routed6.empty() && (!i->ifa_name || !routed6.count(i->ifa_name))) continue;
            sockaddr_in6 sin6{};  // copied, not cast: the entry is a sockaddr of the family checked above
            std::memcpy(&sin6, i->ifa_addr, sizeof sin6);
            asio::ip::address_v6::bytes_type bytes{};
            std::memcpy(bytes.data(), &sin6.sin6_addr, bytes.size());
            const asio::ip::address_v6 a(bytes);
            // Global only: outside clients reach neither a link-local nor a unique-local (fc00::/7) address.
            if (a.is_loopback() || a.is_unspecified() || a.is_link_local() || a.is_site_local() || a.is_multicast() || a.is_v4_mapped() || (bytes[0] & 0xfe) == 0xfc) continue;
            const std::string text = a.to_string();
            if (std::find(h.ipv6.begin(), h.ipv6.end(), text) == h.ipv6.end()) h.ipv6.push_back(text);
            continue;
        }
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_UP)) continue;
        if (!routed.empty() && (!i->ifa_name || !routed.count(i->ifa_name))) continue;
        sockaddr_in sin{};  // copied, not cast: the entry is a sockaddr of the family checked above
        std::memcpy(&sin, i->ifa_addr, sizeof sin);
        const asio::ip::address_v4 a(ntohl(sin.sin_addr.s_addr));
        if (a.is_loopback() || a.is_unspecified()) continue;
        const std::string text = a.to_string();
        if (std::find(h.ipv4.begin(), h.ipv4.end(), text) == h.ipv4.end()) h.ipv4.push_back(text);
    }
    ::freeifaddrs(list);
#endif
    return h;
}

namespace {
std::optional<HostAddresses> g_host_addresses;  // the tests' override
}

void set_host_addresses(std::optional<HostAddresses> addresses) { g_host_addresses = std::move(addresses); }

HostAddresses host_addresses() {
    if (g_host_addresses) return *g_host_addresses;
    return probe_host_addresses();  // each time: the host's addresses change after the start (DHCP, a bridge brought up)
}

// Whether the machine has the address of a listen line, asked of the kernel by a bind that sends nothing; true when it cannot
// be asked. `known`: host_addresses().
static bool address_here(const std::string& listen, const HostAddresses& known) {
#ifndef _WIN32
    std::string host, port;
    asio::error_code ec;
    if (!split_listen(listen, host, port)) return true;
    const asio::ip::udp::endpoint ep(asio::ip::make_address(host, ec), 0);
    if (ec || ep.address().is_unspecified()) return true;
    const auto& list = ep.address().is_v6() ? known.ipv6 : known.ipv4;
    if (std::find(list.begin(), list.end(), ep.address().to_string()) != list.end()) return true;
    const rootpath::Fd fd(::socket(ep.protocol().family(), SOCK_DGRAM | SOCK_CLOEXEC, 0));
    return !fd || ::bind(fd.get(), ep.data(), static_cast<socklen_t>(ep.size())) == 0 || errno != EADDRNOTAVAIL;
#else
    (void)listen;
    return true;
#endif
}

Ipv6Facts ipv6_facts() {
    if (g_ipv6_facts) return *g_ipv6_facts;
    static const Ipv6Facts probed = probe_ipv6();
    return probed;
}

std::vector<std::string> resolve_default_listen(const std::vector<std::string>& given, const Ipv6Facts& facts, std::string& note) {
    std::vector<std::string> out;
    for (const auto& l : given) {
        std::string host, port;
        if (!split_listen(l, host, port) || host != "::") {
            out.push_back(l);
            continue;
        }
        if (!facts.available) {
            out.push_back("0.0.0.0:" + port);
            note = "IPv6 is not available on this host (no AF_INET6 socket): the server's default listeners are IPv4 only, 0.0.0.0 in place of [::]";
        } else if (!facts.dual_stack) {
            out.push_back(l);
            out.push_back("0.0.0.0:" + port);
            note = "this host's IPv6 sockets take no IPv4 connections (net.ipv6.bindv6only = 1): the server's default listeners are [::] and 0.0.0.0 on each port";
        } else {
            out.push_back(l);
        }
    }
    return out;
}

namespace {

fs::path resolve(const fs::path& base_dir, const std::string& p) {
    fs::path path(p);
    if (path.is_relative()) path = base_dir / path;
    return path.lexically_normal();
}

// `to_come` (FileText::folder): there already, and what this account cannot look at in it is taken as written.
std::string resolve_root(const fs::path& base_dir, const std::string& root, const std::string& where, const fs::path& to_come = {}) {
    fs::path root_path = resolve(base_dir, root);
    std::error_code ec;
    if (!fs::is_directory(root_path, ec)) {
        if (!to_come.empty() && (root_path == to_come || (ec == std::errc::permission_denied && root_path.string().starts_with(to_come.string() + "/"))))
            return root_path.string();
        if (ec && ec != std::errc::no_such_file_or_directory)
            fail(where + ": root '" + root_path.string() + "': " + ec.message() +
                 " (this account cannot enter a directory on the way; the site root needs the server's group and 2750)");
        fail(where + ": root '" + root_path.string() + "' is not a directory");
    }
    std::string out = fs::canonical(root_path, ec).string();
    if (ec) fail(where + ": cannot resolve root '" + root_path.string() + "'");
    while (out.size() > 1 && out.back() == '/')
        out.pop_back();
    return out;
}

std::vector<std::string> index_list(const toml::node_view<const toml::node>& n, const std::string& where) {
    auto list = string_list(n, (where + ".index").c_str());
    for (auto& i : list)
        if (i.empty() || i.find('/') != std::string::npos) fail(where + ": index names must be plain file names");
    return list;
}

std::vector<TryStep> try_files_of(const toml::node_view<const toml::node>& n, const std::string& where) {
    try {
        return parse_try_files(string_list(n, (where + ".try_files").c_str()));
    } catch (const std::invalid_argument& e) {
        fail(where + ".try_files: " + e.what());
    }
}

bool symlinks_deny_of(const toml::node_view<const toml::node>& n, bool fallback, const std::string& where) {
    if (!n) return fallback;
    std::string symlinks = to_lower(n.value_or(std::string("allow")));
    if (symlinks != "allow" && symlinks != "deny") fail(where + ": symlinks must be \"allow\" or \"deny\"");
    return symlinks == "deny";
}

// A user or group name as the pool file and the system will take it: a POSIX portable
// name, so it can never carry a path, a space or an ini delimiter. "" when absent.
std::string account_name(const toml::node_view<const toml::node>& n, const std::string& where) {
    const std::string name = n.value_or(std::string());
    if (name.empty()) return name;
    if (name.size() > 32) fail(where + ": name too long");
    for (std::size_t i = 0; i < name.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
                        (i > 0 && ((c >= '0' && c <= '9') || c == '-'));
        if (!ok) fail(where + ": '" + name + "' is not a valid account name");
    }
    return name;
}

// Where the distro's php-fpm keeps its sockets, for generated pools.
std::string default_pools_run() {
#ifdef __APPLE__
    for (const char* prefix : {"/opt/homebrew", "/usr/local"})
        if (fs::is_directory(std::string(prefix) + "/etc/php")) return std::string(prefix) + "/var/run";
#endif
    if (fs::is_directory("/etc/php-fpm.d")) return "/run/php-fpm";  // RHEL, Fedora
    return "/run/php";                                               // Debian, Ubuntu, Alpine
}

std::vector<std::pair<std::string, std::string>> headers_of(const toml::table* t, const std::string& where);

// Whether a CGI variable is the server's to say of each request: RFC 3875 4.1, and what FcgiHandler adds to it
// (prebuild_params, append_request_params; test_cgi_env_names holds this list to them). Every HTTP_* is a field the
// visitor sends (4.1.18). Given by the configuration too, a script would hold two values of one name.
bool request_variable(std::string_view name) {
    static constexpr std::string_view names[] = {
        "AUTH_TYPE", "CONTENT_LENGTH", "CONTENT_TYPE", "DOCUMENT_ROOT", "DOCUMENT_URI", "GATEWAY_INTERFACE", "HTTPS", "PATH_INFO", "PATH_TRANSLATED",
        "QUERY_STRING", "REDIRECT_STATUS", "REMOTE_ADDR", "REMOTE_HOST", "REMOTE_IDENT", "REMOTE_PORT", "REMOTE_USER", "REQUEST_METHOD", "REQUEST_SCHEME",
        "REQUEST_URI", "SCRIPT_FILENAME", "SCRIPT_NAME", "SERVER_ADDR", "SERVER_NAME", "SERVER_PORT", "SERVER_PROTOCOL", "SERVER_SOFTWARE"};
    return name.starts_with("HTTP_") || std::find(std::begin(names), std::end(names), name) != std::end(names);
}

// The proxy's header policy keys of a `proxy = { ... }` table (site defaults or a location).
void parse_proxy_policy(const toml::table& t, const fs::path& base_dir, UpstreamConfig& out, const std::string& where) {
    check_keys(t, {"proxy = {}"}, {}, where);
    if (auto h = t["host"].value<std::string>()) {
        out.host = *h == "pass" || *h == "upstream" ? *h : to_lower(*h);
        if (out.host.empty() || out.host.find_first_of(" \t\r\n/") != std::string::npos)
            fail(where + ".host must be \"pass\", \"upstream\" or a host name");
    }
    if (auto f = t["forwarded"].value<std::string>()) {
        out.forwarded = to_lower(*f);
        if (out.forwarded != "x-forwarded" && out.forwarded != "forwarded" && out.forwarded != "both" &&
            out.forwarded != "off")
            fail(where + ".forwarded must be \"x-forwarded\", \"forwarded\", \"both\" or \"off\"");
    }
    if (t.contains("request_headers")) {
        auto* ht = t["request_headers"].as_table();
        if (!ht) fail(where + ".request_headers must be a table");
        for (auto& [name, value] : headers_of(ht, where + ".request_headers")) {
            bool replaced = false;
            for (auto& existing : out.set_headers)
                if (Headers::iequals(existing.first, name)) {
                    existing.second = value;
                    replaced = true;
                }
            if (!replaced) out.set_headers.emplace_back(name, value);
        }
    }
    if (t.contains("hide"))
        for (const auto& name : string_list(t["hide"], (where + ".hide").c_str())) {
            for (unsigned char c : name)
                if (c <= 0x20 || c == ':' || c == 0x7f) fail(where + ".hide: bad field name '" + name + "'");
            out.hide.push_back(name);
        }
    if (auto r = t["redirects"].value<std::string>()) {
        const std::string mode = to_lower(*r);
        if (mode != "rewrite" && mode != "pass") fail(where + ".redirects must be \"rewrite\" or \"pass\"");
        out.rewrite_redirects = mode == "rewrite";
    }
    // Whose the idle connections to the origin are (docs/design-upstream-pool.md): each worker's
    // own, or the workers' together.
    if (auto v = t["pool"].value<std::string>()) {
        if (*v != "worker" && *v != "shared") fail(where + ".pool must be \"worker\" or \"shared\"");
        out.options.shared_pool = *v == "shared";
    } else if (t.contains("pool")) {
        fail(where + ".pool must be \"worker\" or \"shared\"");
    }
    if (auto tt = t["tls"].as_table()) {
        check_keys(*tt, {"proxy tls = {}"}, {}, where + ".tls");
        out.tls.verify = (*tt)["verify"].value_or(out.tls.verify);
        out.tls.server_name = (*tt)["server_name"].value_or(out.tls.server_name);
        // One host name or one address (the alpha.145 report's O2): a value that is neither could only fail at
        // the first request, or be sent to the origin as a name no host has.
        if (!out.tls.server_name.empty())
            if (const std::string why = check_peer_name(out.tls.server_name); !why.empty()) fail(where + ".tls.server_name = " + why);
        if (auto ca = (*tt)["ca"].value<std::string>()) {
            out.tls.ca_file = resolve(base_dir, *ca).string();
            if (!fs::is_regular_file(out.tls.ca_file)) fail(where + ".tls.ca: file not found: " + out.tls.ca_file);
            std::error_code ec;
            const fs::path canon = fs::canonical(out.tls.ca_file, ec);  // like roots: symlinks resolved (macOS /var -> /private/var)
            if (!ec) out.tls.ca_file = canon.string();
        }
    } else if (t.contains("tls")) {
        fail(where + ".tls must be a table { verify, server_name, ca }");
    }
    out.upgrade = t["upgrade"].value_or(out.upgrade);
    if (auto v = t["tunnel_timeout"].value<std::int64_t>()) {
        if (*v < 0 || *v > 86400 * 30) fail(where + ".tunnel_timeout out of range (seconds, 0 = none)");
        out.tunnel_timeout_s = static_cast<std::uint32_t>(*v);
    }
}

constexpr double kMostSeconds = 366.0 * 86400;

// `php = { ... }` (site) or `fastcgi = { ... }` (location): socket plus options, on top of `base`.
void parse_fcgi_table(const toml::table& t, const fs::path& base_dir, FcgiConfig& out, const std::string& where) {
    if (auto sock = t["socket"].value<std::string>()) {
        std::string text = *sock;
        if (!text.starts_with("unix:") && text.find(':') == std::string::npos)
            text = resolve(base_dir, text).string();  // a bare path: relative to the config file
        std::string err;
        if (!parse_fcgi_address(text, out.address, err)) fail(where + ".socket: " + err);
        out.addresses = {out.address};
        out.configured = true;
    }
    if (auto rr = t["remote_root"].value<std::string>()) {
        if (rr->empty() || (*rr)[0] != '/') fail(where + ".remote_root must be an absolute path");
        out.remote_root = *rr;
        while (out.remote_root.size() > 1 && out.remote_root.back() == '/') out.remote_root.pop_back();
    }
    out.options.buffering = t["buffering"].value_or(out.options.buffering);
    out.options.keep_conn = t["keep_conn"].value_or(out.options.keep_conn);
    auto seconds = [&](const char* key, std::chrono::milliseconds& target) {
        if (auto v = t[key].value<double>()) {
            if (!(*v > 0 && *v <= kMostSeconds)) fail(where + "." + key + " must be positive, a year at most (seconds)");  // nan too
            target = std::chrono::milliseconds(static_cast<long long>(*v * 1000));
        }
    };
    seconds("connect_timeout", out.options.connect_timeout);
    seconds("send_timeout", out.options.send_timeout);
    seconds("read_timeout", out.options.read_timeout);
    seconds("queue_wait", out.options.queue_wait);
    out.options.buffer_max = size_node(t["buffer_max"], out.options.buffer_max, (where + ".buffer_max").c_str());
    out.options.head_max = size_node(t["head_max"], out.options.head_max, (where + ".head_max").c_str());
    out.options.buffer_file_max = size_node(t["buffer_file_max"], static_cast<std::size_t>(out.options.buffer_file_max),
                                            (where + ".buffer_file_max").c_str());
    if (out.options.head_max < 1024) fail(where + ".head_max must be at least 1024");
    out.options.request_buffering = t["request_buffering"].value_or(out.options.request_buffering);
    out.options.path_info = t["path_info"].value_or(out.options.path_info);
    out.options.request_buffer_max =
        size_node(t["request_buffer_max"], out.options.request_buffer_max, (where + ".request_buffer_max").c_str());
    auto count = [&](const char* key, std::size_t& target, std::int64_t lo, std::int64_t hi) {
        if (auto v = t[key].value<std::int64_t>()) {
            if (*v < lo || *v > hi) fail(where + "." + key + " out of range");
            target = static_cast<std::size_t>(*v);
        }
    };
    count("max_idle", out.options.max_idle, 0, 1024);
    if (auto v = t["idle_timeout"].value<double>()) {  // 0 allowed: keep until the peer closes
        if (!(*v >= 0 && *v <= kMostSeconds)) fail(where + ".idle_timeout must be 0 or positive, a year at most (seconds)");
        out.options.idle_timeout = std::chrono::milliseconds(static_cast<long long>(*v * 1000));
    }
    if (auto v = t["max_fails"].value<std::int64_t>()) {
        if (*v < 1 || *v > 1000) fail(where + ".max_fails out of range");
        out.options.max_fails = static_cast<unsigned>(*v);
    }
    seconds("fail_timeout", out.options.fail_timeout);
    count("max_connections", out.options.max_connections, 1, 65536);
    count("queue_depth", out.options.queue_depth, 0, 1 << 20);
    if (auto v = t["priority_reserve"].value<double>()) {
        if (!(*v >= 0.0 && *v <= 1.0)) fail(where + ".priority_reserve must be in [0, 1]");
        out.options.priority_reserve = *v;
    }
}

// `where` names the table itself (a proxy's ".request_headers"), so a message
// points at the key the administrator wrote.
std::vector<std::pair<std::string, std::string>> headers_of(const toml::table* t, const std::string& where) {
    std::vector<std::pair<std::string, std::string>> out;
    if (!t) return out;
    for (auto& [name, node] : *t) {
        auto value = node.value<std::string>();
        if (!value) fail(where + "." + std::string(name.str()) + " must be a string");
        for (unsigned char c : name.str())
            if (c <= 0x20 || c == ':' || c == 0x7f)
                fail(where + ": bad field name '" + std::string(name.str()) + "'");
        for (unsigned char c : *value)
            if ((c < 0x20 && c != '\t') || c == 0x7f)
                fail(where + "." + std::string(name.str()) + ": control character in value");
        out.emplace_back(std::string(name.str()), *value);
    }
    return out;
}

// `upstream = "http://host:port"` or a list of them (a group: round-robin per worker,
// failed members skipped, see max_fails / fail_timeout), on a location or on a site
// (the `app = "proxy"` preset). A URI part ("http://host:port/" or ".../v1/") replaces
// the location's prefix (nginx proxy_pass semantics) and needs a prefix location.
void parse_upstreams(const toml::node_view<const toml::node>& n, UpstreamConfig& out, bool prefix_location,
                     const std::string& where) {
    std::vector<std::string> upstreams;
    if (auto up = n.value<std::string>()) upstreams.push_back(*up);
    else if (n) upstreams = string_list(n, where.c_str());
    if (n && upstreams.empty()) fail(where + ": empty list");
    for (std::size_t i = 0; i < upstreams.size(); ++i) {
        std::string text = upstreams[i];
        bool tls = false;
        if (text.starts_with("http://")) text = text.substr(7);
        else if (text.starts_with("https://")) {
            text = text.substr(8);
            tls = true;
#ifndef AGENSIO_HAS_TLS
            fail(where + ": https:// needs a build with TLS");
#endif
        }
        std::string rewrite;
        if (!text.starts_with("unix:")) {
            if (const std::size_t slash = text.find('/'); slash != std::string::npos) {
                rewrite = text.substr(slash);
                text.resize(slash);
                if (!prefix_location) fail(where + ": a URI part needs a prefix location");
                if (rewrite.back() != '/') rewrite += '/';
            }
        }
        if (i == 0) out.rewrite = rewrite;
        else if (rewrite != out.rewrite) fail(where + ": every member of the group needs the same URI part");
        UpstreamAddress a;
        std::string err;
        if (!parse_upstream_address(text, a, err)) fail(where + ": " + err);
        if (tls) {
            if (a.unix) fail(where + ": TLS over a unix socket is not supported");
            a.tls = true;
            a.key = "https://" + a.key;
        }
        for (const auto& other : out.addresses)
            if (other.key == a.key) fail(where + ": " + a.key + " listed twice");
        out.addresses.push_back(std::move(a));
    }
    if (!out.addresses.empty()) {
        out.address = out.addresses.front();
        out.configured = true;
    }
}

// What a location that answers nothing is written as instead (docs/design-refusals.md 8).
std::string refuse_line(const std::string& path) {
    return "a path never answered is a line of the site's refuse, which no location steps around: refuse = [\"" + path + "\"] (rules.refuse on a managed site)";
}

void parse_location(const toml::table& t, const fs::path& base_dir, SiteConfig& site, const std::string& where) {
    // `php` is the site's table (its pool, the FastCGI options of all its PHP); a location's own are its
    // fastcgi table. Said for this key, since the site's table is the one thing a root additions file
    // cannot reach (the alpha.139 report, F1 and F2: a managed PHP site's streaming location).
    if (t.contains("php"))
        fail(where + ": unknown key 'php': a location's FastCGI options are its fastcgi table, with handler = \"fastcgi\" (without a "
                     "socket it uses the site's PHP pool), so handler = \"fastcgi\" and fastcgi = { buffering = false } stream its answers; "
                     "php = { ... } is the site's table, for all of its PHP");
    check_keys(t, {"[[site.location]]"}, {}, where);
    LocationConfig loc;
    auto path = t["path"].value<std::string>();
    if (!path || path->empty() || ((*path)[0] != '/' && (*path)[0] != '.'))
        fail(where + ": 'path' is required and must start with '/' (or '.' for a suffix location)");
    loc.path = *path;
    loc.path_only = std::all_of(t.begin(), t.end(), [](const auto& kv) { return kv.first.str() == "path" || kv.first.str() == "match"; });
    if (loc.path[0] == '.') loc.path.insert(0, "/");  // ".php" and "/.php" both mean the suffix ".php"
    std::string match = to_lower(t["match"].value_or(std::string("prefix")));
    if (match != "prefix" && match != "exact" && match != "suffix")
        fail(where + ": match must be \"prefix\", \"exact\" or \"suffix\"");
    loc.exact = match == "exact";
    loc.suffix = match == "suffix";
    if (loc.suffix) {
        if (loc.path.size() < 2) fail(where + ": a suffix location needs an ending such as \".php\"");
        loc.path.erase(0, 1);  // the leading '/' only marks it as a path; ".php" is what is matched
        // Matched in any case and with a segment's trailing dots dropped (Router::suffix_hit), as refuse is.
        if (loc.path.back() == '.')
            fail(where + ": the ending \"" + loc.path + "\" never matches: trailing dots are ignored (x.php. is x.php), so write it without them");
    }
    // A directory that serves its media and nothing else (Grav's user/data): what `refuse` cannot say. A
    // script's ending is still its suffix location's (docs/design-refusals.md 7.4).
    if (t.contains("allow_suffixes")) {
        loc.allow_suffixes = string_list(t["allow_suffixes"], (where + ".allow_suffixes").c_str());
        for (const auto& d : loc.allow_suffixes)
            if (d.size() < 2 || d[0] != '.') fail(where + ".allow_suffixes: entries are endings such as \".png\"");
    }
    // A suffix location that takes a script only when it lies directly in one directory (Drupal's rule:
    // "/" and "/core/"; docs/design-preset-keys.md 4). Matched against the normalised path as written,
    // so a value normalisation would change could never match.
    if (auto dir = t["scripts_only_directly_in"].value<std::string>()) {
        if (!loc.suffix) fail(where + ": 'scripts_only_directly_in' applies to suffix locations only");
        std::string norm;
        if (!normalize_target(*dir, norm) || norm != *dir || dir->back() != '/' || dir->find('*') != std::string::npos)
            fail(where + ".scripts_only_directly_in: a directory such as \"/\" or \"/core/\": it starts and ends with '/', is "
                         "normalised (no '//', '.' or '..' segment, no escape) and holds no '*', '?', '#' or control character");
        loc.script_dir = *dir;
    } else if (t.contains("scripts_only_directly_in")) {
        fail(where + ": 'scripts_only_directly_in' must be a string");
    }
    for (const auto& other : site.locations) {
        // Two spellings of one ending are one ending: ".php" and ".PHP" take the same paths.
        const bool same_path = loc.suffix ? Headers::iequals(other.path, loc.path) : other.path == loc.path;
        if (!same_path || other.exact != loc.exact || other.suffix != loc.suffix) continue;
        if (other.script_dir == loc.script_dir)
            fail(where + ": duplicate location '" + loc.path + "'" + (loc.script_dir.empty() ? "" : " for scripts directly in " + loc.script_dir) +
                 "; the site has one there already (its own lines, or a managed site's rules), so keep one of the two");
        // The first of one ending in the order written whose directory matches takes the request.
        if (other.script_dir.empty())
            fail(where + ": the suffix location " + loc.path + " for scripts directly in " + loc.script_dir +
                 " never answers: an earlier one for " + loc.path + " takes a script in any directory; write this one before it");
    }
    if (auto root = t["root"].value<std::string>()) loc.root = resolve_root(base_dir, *root, where);
    else loc.root = site.root;
    if (auto alias = t["alias"].value<std::string>()) {
        if (t.contains("root")) fail(where + ": 'root' and 'alias' are mutually exclusive");
        if (loc.exact || loc.suffix || loc.path.back() != '/')
            fail(where + ": 'alias' needs a prefix path ending with '/'");
        loc.alias = resolve_root(base_dir, *alias, where);
    }
    loc.index = t.contains("index") ? index_list(t["index"], where) : site.index;
    loc.try_files = t.contains("try_files") ? try_files_of(t["try_files"], where) : site.try_files;
    loc.hidden_files = t["hidden_files"].value_or(site.hidden_files);
    loc.symlinks_deny = symlinks_deny_of(t["symlinks"], site.symlinks_deny, where);
    // `upstream = "http://host:port"` (or unix:/path) makes a proxy location; `proxy = { ... }`
    // carries the options (the same keys as php/fastcgi) and may name the upstream too.
    // The site's `proxy = { ... }` is the default; the location's table refines it. A
    // location without its own `upstream` inherits the site's (the proxy preset's origin).
    loc.proxy = site.proxy;
    loc.proxy.of_site = !t.contains("upstream");
    if (t.contains("upstream")) {
        loc.proxy.addresses.clear();
        loc.proxy.configured = false;
        loc.proxy.rewrite.clear();
    }
    if (auto pt = t["proxy"].as_table()) {
        parse_fcgi_table(*pt, base_dir, loc.proxy, where + ".proxy");
        parse_proxy_policy(*pt, base_dir, loc.proxy, where + ".proxy");
    } else if (t.contains("proxy")) {
        fail(where + ": 'proxy' must be a table");
    }
    parse_upstreams(t["upstream"], loc.proxy, !loc.exact && !loc.suffix, where + ".upstream");
    if (t.contains("upstream") && !t.contains("handler")) loc.handler = "proxy";  // the site's origin needs handler = "proxy"
    else if (t.contains("cgi") && !t.contains("handler")) loc.handler = "cgi";
    else loc.handler = to_lower(t["handler"].value_or(std::string("static")));
    loc.no_handler = !t.contains("handler") && !t.contains("upstream") && !t.contains("cgi");
    if (loc.handler == "static") {
        loc.kind = HandlerKind::static_;
        // A subtree never answered is a line of `refuse`, however it is spelled (docs/design-refusals.md 9):
        // below such a location a .php still runs. "/" is the rest of the site, which no pattern says, and
        // an exact path has nothing below it.
        if (t.contains("try_files") && !loc.exact && !loc.suffix && loc.path != "/" && loc.try_files.size() == 1 &&
            loc.try_files.front().kind == TryStep::Kind::status && loc.try_files.front().status == 404)
            fail(where + ": try_files = [\"=404\"] alone serves nothing below " + loc.path + ", where a script of the site still runs; " + refuse_line(loc.path));
    } else if (loc.handler == "fastcgi") {
        loc.kind = HandlerKind::fastcgi;
        loc.fastcgi = site.php;  // site-level `php = { socket = ... }` is the default
        if (auto ft = t["fastcgi"].as_table()) {
            check_keys(*ft, {"php = {}"}, {}, where + ".fastcgi");
            parse_fcgi_table(*ft, base_dir, loc.fastcgi, where + ".fastcgi");
            loc.fastcgi.own_table = true;
        }
        else if (t.contains("fastcgi")) fail(where + ": 'fastcgi' must be a table");
        if (!loc.fastcgi.configured)
            fail(where + ": handler \"fastcgi\" needs fastcgi.socket here or php.socket on the site");
        loc.methods = kFcgiMethods;
        loc.allow = allow_header(kFcgiMethods);
        loc.priority = t["priority"].value_or(false);
    } else if (loc.handler == "httparena") {
        // The HttpArena benchmark endpoints, in-process (bench/httparena/); a build option,
        // never in a release binary.
#ifdef AGENSIO_HTTPARENA
        loc.kind = HandlerKind::httparena;
        std::string dataset = "/data/dataset.json";
        if (auto ht = t["httparena"].as_table()) {
            for (const auto& [k, v] : *ht)
                if (k != "dataset") fail(where + ".httparena: unknown key \"" + std::string(k.str()) + "\"");
            if (auto d = (*ht)["dataset"].value<std::string>()) dataset = resolve(base_dir, *d).string();
        } else if (t.contains("httparena")) {
            fail(where + ": 'httparena' must be a table");
        }
        std::string error;
        loc.httparena = load_httparena_dataset(dataset, error);
        if (!loc.httparena) fail(where + ".httparena.dataset: " + error);
        loc.methods = (kStaticMethods & ~method_bit(Method::options)) | method_bit(Method::post);
        loc.allow = allow_header(loc.methods);
#else
        fail(where + ": handler \"httparena\" needs a build with -DAGENSIO_HTTPARENA=ON (the benchmark handler is not in this binary)");
#endif
    } else if (loc.handler == "cgi") {
        // A process per request: the pool caps them per worker (max_connections, default 8)
        // and queues the rest; the script's own output is the response. A directory URI runs the
        // location's own index, index.cgi unless it names one: never the site's index.html as a
        // script (before alpha.70 it inherited the site's list).
        loc.kind = HandlerKind::cgi;
        if (!t.contains("index")) loc.index = {"index.cgi"};
        loc.cgi.options.max_connections = 8;
        loc.cgi.options.queue_depth = 32;
        loc.cgi.options.read_timeout = std::chrono::milliseconds(30000);
        loc.cgi.options.keep_conn = false;
        if (auto ct = t["cgi"].as_table()) {
            // Its own rows: the exchange's keys a CGI process uses (until 0.1.0-alpha.142 every php row, a pool's
            // keys doing nothing here).
            check_keys(*ct, {"cgi = {}"}, {}, where + ".cgi");
            parse_fcgi_table(*ct, base_dir, loc.cgi, where + ".cgi");
            if (auto ip = (*ct)["interpreter"].value<std::string>()) {
                loc.cgi.interpreter = resolve(base_dir, *ip).string();
                if (!fs::is_regular_file(loc.cgi.interpreter))
                    fail(where + ".cgi.interpreter: file not found: " + loc.cgi.interpreter);
            }
            if ((*ct).contains("env")) {
                auto* et = (*ct)["env"].as_table();
                if (!et) fail(where + ".cgi.env must be a table");
                for (auto& [name, value] : headers_of(et, where + ".cgi.env")) {
                    if (name.find('=') != std::string::npos) fail(where + ".cgi.env: bad name '" + name + "'");
                    if (request_variable(name))
                        fail(where + ".cgi.env: " + name + " tells the script about its request, and agensio alone sets it: give a value of your own another name (docs/configuration.md 13)");
                    loc.cgi.env.emplace_back(name, value);
                }
            }
        } else if (t.contains("cgi")) {
            fail(where + ": 'cgi' must be a table");
        }
        // The PATH of a script whose location names none.
        if (std::none_of(loc.cgi.env.begin(), loc.cgi.env.end(), [](const auto& e) { return e.first == "PATH"; }))
            loc.cgi.env.emplace_back("PATH", "/usr/local/bin:/usr/bin:/bin");
        loc.cgi.address.key = "cgi:" + site.server_names.front() + loc.path;  // one pool per location
        loc.cgi.addresses = {loc.cgi.address};
        loc.cgi.configured = true;
        loc.methods = kFcgiMethods;
        loc.allow = allow_header(kFcgiMethods);
        loc.priority = t["priority"].value_or(false);
    } else if (loc.handler == "proxy") {
        loc.kind = HandlerKind::proxy;
        if (!loc.proxy.configured) fail(where + ": handler \"proxy\" needs upstream = \"http://host:port\"");
        loc.methods = kFcgiMethods;  // every method an application may see
        loc.allow = allow_header(kFcgiMethods);
        loc.priority = t["priority"].value_or(false);
    } else if (loc.handler == "deny") {
        // Every script of an ending but the ones other locations run: 404 whatever exists, answered
        // without a lookup. A path or a directory is a pattern of `refuse`, which no location steps
        // around (docs/design-refusals.md 8); "/" is the rest of the site, which no pattern says.
        if (!loc.suffix)
            fail(where + ": handler = \"deny\" is for a suffix location (path = \".php\", match = \"suffix\"); " +
                 (loc.path == "/" ? "to answer nothing but the site's other locations, write try_files = [\"=404\"] on \"/\"" : refuse_line(loc.path)));
        loc.kind = HandlerKind::static_;
        loc.try_files = parse_try_files({"=404"});
    } else {
        fail(where + ": handler \"" + loc.handler + "\" is not available (\"static\", \"fastcgi\", \"proxy\", \"cgi\" or \"deny\")");
    }
    // A table for a handler this location does not run would be ignored: refused instead of serving
    // the location as something else (the cookbook's finding, alpha.71: `proxy = {...}` without
    // `upstream` served the site's files where an application was meant).
    if (t.contains("proxy") && loc.kind != HandlerKind::proxy)
        fail(where + ": proxy = {...} is for a location that proxies; add upstream = \"http://host:port\" (or handler = \"proxy\" for the site's upstream), or remove it");
    if (t.contains("fastcgi") && loc.kind != HandlerKind::fastcgi)
        fail(where + ": fastcgi = {...} is for a FastCGI location; add handler = \"fastcgi\" (or remove it)");
    if (t.contains("cgi") && loc.kind != HandlerKind::cgi)
        fail(where + ": cgi = {...} is for a CGI location, and handler = \"" + loc.handler + "\" runs another; remove one of them");
    if (loc.kind == HandlerKind::fastcgi) loc.fastcgi.params_prefix = FcgiHandler::prebuild_params(site, loc);
    if (t.contains("methods")) {
        // What the handler serves: an application behind FastCGI, a proxy or CGI may see every method
        // (their default too); the static handler GET, HEAD and OPTIONS (before alpha.71 a proxy or CGI
        // location's list was checked against the static set, so methods = ["POST"] was refused there).
        const bool application = loc.kind == HandlerKind::fastcgi || loc.kind == HandlerKind::proxy || loc.kind == HandlerKind::cgi;
        const MethodSet implemented = application ? kFcgiMethods : kStaticMethods;
        MethodSet set = 0;
        for (const auto& name : string_list(t["methods"], (where + ".methods").c_str())) {
            Method m;
            if (!parse_method(name, m) || m == Method::trace || m == Method::connect || m == Method::other)
                fail(where + ".methods: unknown method '" + name + "'");
            if (!(implemented & method_bit(m)))
                fail(where + ".methods: the " + loc.handler + " handler does not implement " + name);
            set |= method_bit(m);
        }
        if (set == 0) fail(where + ".methods must list at least one method");
        loc.methods = set;
        loc.allow = allow_header(set);
    }
    site.locations.push_back(std::move(loc));
}

// A preset is the whole configuration of a common kind of site. It never overrides what
// the site configured by hand: a location the site already defines is left alone, and
// try_files is only set when the site did not set one.
// ---------------------------------------------------------------- PHP presets as data
// One shape covers every PHP application: where its document root is, whether requests
// for missing paths reach a front controller, whether any .php runs or only the front
// controller, which directories may hold files but never run PHP, which files answer
// 404 whatever is on disk, and which other suffixes are PHP source or private data in
// disguise. A new application is a row here plus a fixture in tests/ and a section in
// docs/configuration.md; the expansion below is shared, so a rule fixed once holds for all.
namespace {

// PHP source in any spelling: answered 404, never served as a download.
// Every spelling php-fpm or a misconfigured handler might run, and the ones that leak
// source: Drupal's .htaccess list (php|phar|pht|phtm|phtml|php[0-9]). Matched without
// regard to case and to trailing dots, as `refuse` compares.
const std::vector<std::string> kPhpSuffixes = {".php",  ".phtml", ".phar", ".pht",  ".phtm", ".php2", ".php3",
                                               ".php4", ".php5",  ".php6", ".php7", ".php8", ".phps"};

struct Shield {
    const char* path;   // files served, nothing PHP-like ever runs: what may not be answered below it is patterns (preset_patterns, apply_preset)
    const char* cache;  // Cache-Control added, or nullptr
    bool fallback = false;  // a missing file goes to the front controller (Drupal makes image styles and aggregates on request)
    const std::vector<std::string>* extra = nullptr;  // endings refused below this shield besides the shared list (Grav's system/, user/)
    // When set, only these endings are served below the shield and everything else is 404
    // (Grav's user/accounts avatars, user/data media).
    const std::vector<std::string>* allow = nullptr;
};

struct PhpPreset {
    const char* name;
    const char* summary;        // one sentence for the catalogue (`agensio ctl presets`, the MCP tool)
    const char* subdir;         // served below the given root ("public", "web"), "" = the root itself
    bool subdir_required;       // the subdirectory must exist (Laravel); else used only when it holds index.php
    std::vector<std::string> index;
    bool front_controller;      // missing paths go to /index.php?$query_string, else 404
    bool any_php;               // every .php runs through FastCGI; false: only /index.php, the rest refused
    std::vector<std::string> refuse;  // suffixes refused everywhere besides PHP (source spellings, dumps, backups)
    std::vector<Shield> shields;
    std::vector<const char*> never;   // exact paths answered 404 (credentials and their common copies, lock files)
    const char* source;               // official archive of the newest release ("" = none; site-install needs a URL or an upload)
    const char* source_versioned;     // the same with {version} in it ("" = only the newest)
    std::vector<const char*> secrets; // the credential files among `never`: created 0600 by every write path, checked by the hosting rules
    const char* uploads;              // where the application puts what users upload, relative to the served root ("" = unknown); health looks there first
    std::vector<const char*> never_dirs;  // directories answered 404 whole, whatever is in them (Grav's logs/, backup/): a preset that
                                          // borrowed another's rules could never supply these (2026-09-23 live report)
    std::vector<const char*> login_paths; // where the application's login form posts (the fail2ban jail counts attempts there, 2026-10-02)
    // With any_php: where a script may sit, directly ("/" the root, "/core/"); empty = anywhere.
    // Drupal's .htaccess refuses PHP below every other directory (2026-10-07).
    std::vector<const char*> php_dirs = {};
    std::vector<const char*> entries = {};  // further exact .php entry points (Drupal 10's statistics.php)
};

// What every PHP preset refuses besides PHP itself, on its root and under its shields: the
// include suffix PHP code ships as (.inc, served as text by a bare Apache, which is why
// every hardening guide denies it) and editor or copy backups of anything (a backup of
// PHP source is source; nothing public is spelled so). One list for all presets, since
// testing each against its own let wordpress fall behind drupal (2026-09-20 report:
// x.inc and x.php~ under wp-content/uploads were served as source).
// Paths scanners probe on a Rails site, answered 404 by agensio itself. Nothing of the
// project is served from disk under app = "rails" (Rails' own public file server answers
// public/ behind the proxy), so before 2026-09-27 these reached Puma and cost an
// application round trip and a log line each. Exact paths, directories no application
// routes to (a trailing '/'), and every name that begins with /.env (a trailing '*': the
// project's .env files, dotenv-rails' .env.local and .env.production among them; until
// alpha.157 /.env and /.env.production alone, the alpha.156 trial); the rest of the URL
// space stays the application's.
const std::vector<const char*> kRailsRefused = {"/config/master.key", "/config/database.yml", "/config/secrets.yml", "/config/credentials.yml.enc",
                                                "/config/credentials/", "/.env*", "/.kamal/", "/.git/", "/Gemfile", "/Gemfile.lock",
                                                "/Gemfile.local", "/log/production.log", "/storage/"};
// Endings a Rails site never answers through the application, wherever the files live:
// databases, logs, keys and dumps (2026-09-27 Writebook report: its database is
// storage/db/production.sqlite3, not the `rails new` layout the exact list knew). /storage/
// is refused whole: Rails keeps its databases and Active Storage's disk files there and
// routes none of it (Active Storage answers under /rails/active_storage/). /log/ is not, as
// an application may route a /log/ of its own; the .log ending covers the files.
const std::vector<std::string> kRailsRefusedEndings = {".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal", ".log", ".key", ".sql"};

// A Django site (2026-09-28, the Wagtail report): nothing of the project is served from disk
// but /static/ (collectstatic's output) and /media/ (uploads); these paths scanners probe are
// answered 404 by agensio itself, and the endings (Python source, its bytecode, databases,
// logs, keys, dumps) wherever they appear, on the application's paths and on the two served
// directories alike. /.env* is every name that begins with it (python-dotenv's and
// django-environ's .env files; /.env alone until alpha.157, the alpha.156 trial).
const std::vector<const char*> kDjangoRefused = {"/.env*", "/.git/", "/manage.py", "/requirements.txt", "/agensio_settings.py",
                                                 "/db.sqlite3", "/Dockerfile", "/.dockerignore"};
// The name collectstatic gives a file with ManifestStaticFilesStorage (Wagtail's default): the name, a dot,
// twelve hex digits of its MD5, a dot and its ending, below /static/ (docs/headers.md 4.3).
constexpr std::string_view kDjangoHashed = "^/static/.+\\.[0-9a-f]{12}\\.[^./]+$";

const std::vector<std::string> kDjangoRefusedEndings = {".py", ".pyc", ".pyo", ".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal",
                                                        ".log", ".key", ".sql", ".env"};

// A Node site (2026-09-28, the Uptime Kuma report): every request goes to the application,
// which serves its own files; these paths and endings scanners probe are answered 404 by
// agensio itself, never proxied (the project's dependencies and manifests, its secrets, and
// databases and logs wherever they are: Kuma keeps kuma.db in data/). /.env* is every name
// that begins with it: dotenv-flow, Next.js and Vite keep .env.local and .env.production at
// the project's top (/.env alone until alpha.157, the alpha.156 trial's F1).
const std::vector<const char*> kNodeRefused = {"/.env*", "/.git/", "/.npmrc", "/node_modules/", "/package.json", "/package-lock.json",
                                               "/npm-shrinkwrap.json", "/yarn.lock", "/pnpm-lock.yaml"};
// A SQLite database by each ending applications give it, with the journals beside it: -wal holds the rows not
// yet written back, -journal a transaction's former pages, -shm the WAL's index (sqlite.org/tempfiles.html).
// One list for every preset that refuses databases (alpha.155: Node's had no journals for .sqlite; alpha.156:
// the PHP presets' none at all).
const std::vector<std::string> kSqliteFiles = {".db",      ".db-wal",      ".db-shm",      ".db-journal",
                                               ".sqlite",  ".sqlite-wal",  ".sqlite-shm",  ".sqlite-journal",
                                               ".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal"};
const std::vector<std::string> kNodeRefusedEndings = [] {
    std::vector<std::string> v = kSqliteFiles;
    for (const char* s : {".log", ".key", ".sql", ".env"}) v.emplace_back(s);
    return v;
}();

// A Laravel Rust or Laravel Go site (docs/design-site-operations.md 28.2): every request goes to the
// application, which serves only public/ (and its public disk at /storage); the paths scanners probe
// first are answered 404 by agensio, never forwarded, and the endings are Node's (databases, logs, keys,
// dumps, env files wherever they are). /.env* is every name that begins with it (.env.production,
// .env.backup, .env.local), which the Laravel PHP preset refuses as dotfiles (alpha.156: the alpha.154
// trial found them forwarded; the other application presets since alpha.157).
const std::vector<const char*> kBinaryRefused = {"/.env*", "/.git/"};

const std::vector<std::string> kSourceBackups = [] {
    std::vector<std::string> v = {".inc", ".bak", ".orig", ".save", ".swp", ".swo", "~",
                                  // logs and database dumps (2026-09-23 live report: a Grav site's logs/grav.log
                                  // named its backup archive; WordPress's wp-content/debug.log is the classic)
                                  ".log", ".sql"};
    // SQLite files (2026-10-01, the Kanboard proposal: under app = "php" its data/db.sqlite was downloadable;
    // drupal refused them already), with their journals since alpha.156 (data/db.sqlite-wal was served).
    v.insert(v.end(), kSqliteFiles.begin(), kSqliteFiles.end());
    return v;
}();

// Grav's own nginx recipe (webserver-configs/nginx.conf) and its user-folder-exposure
// guidance (learn.getgrav.org/2/security/user-folder-exposure): below system/ and vendor/
// only assets are served; below user/ (pages, themes, plugins) images, css, js and fonts
// are, never yaml, md, json, twig or scripts; user/accounts/ answers avatar images alone
// and user/data/ public media alone (svg left out on purpose: a stored-XSS vector); the
// public caches images/ and assets/ never run or serve scripts. The PHP spellings come
// from kPhpSuffixes on every shield.
const std::vector<std::string> kGravSystemDeny = {".txt", ".xml", ".md",  ".html", ".htm", ".shtml", ".shtm", ".json",
                                                  ".yaml", ".yml", ".pl", ".py",   ".cgi", ".twig",  ".sh",   ".bat"};
const std::vector<std::string> kGravUserDeny = {".txt", ".md",  ".json", ".yaml", ".yml", ".pl",
                                                ".py",  ".cgi", ".twig", ".sh",   ".bat"};
const std::vector<std::string> kGravScripts = {".pl", ".py", ".cgi", ".sh", ".bat"};
const std::vector<std::string> kGravAvatars = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".bmp", ".ico"};
const std::vector<std::string> kGravPublicMedia = {".jpg", ".jpeg", ".png",  ".gif",  ".webp", ".avif", ".bmp",
                                                   ".ico", ".mp4",  ".webm", ".ogg",  ".ogv",  ".mov",  ".mp3",
                                                   ".wav", ".m4a",  ".flac", ".pdf",  ".woff2", ".woff", ".ttf",
                                                   ".otf", ".eot",  ".css",  ".js"};

// Drupal's .htaccess, the part that matters: PHP source in its other spellings, templates,
// translations, dumps, and the shared list above.
// Drupal's own spellings on top of the shared list (built from it, so an ending added to
// the shared list can never fall behind here again: .log did, 2026-09-23).
const std::vector<std::string> kDrupalSource = [] {
    std::vector<std::string> v = kSourceBackups;
    for (const char* s : {".install", ".module", ".theme", ".engine", ".profile", ".make", ".po", ".twig", ".yml", ".yaml", ".tpl", ".xtmpl",
                          // the rest of its FilesMatch (10.5 and 11): shell scripts, and these names in any
                          // directory (a module's or a theme's own package.json too)
                          ".sh", "/composer.json", "/composer.lock", "/package.json", "/package-lock.json", "/yarn.lock", "/web.config"})
        v.emplace_back(s);
    return v;
}();

const std::vector<PhpPreset> kPhpPresets = {
    // Plain PHP: any script runs, missing paths are 404, no front controller.
    {"php", "Plain PHP: every .php under the root runs, missing paths are 404, no front controller; .inc, editor backups, logs, dumps and SQLite files with their journals are refused, web.config never served. An application's own rules (which .php run, private directories, cached assets, nice URLs) come as the site's `rules`.",
     "", false, {"index.php", "index.html"}, false, true, kSourceBackups, {}, {"/web.config"}, "", "", {}, "", {}, {}},
    // Laravel (and Statamic): one entry point; any other .php is refused, never served as
    // source (2026-09-19); Vite's hashed build output cached for a year.
    {"laravel", "Laravel and Statamic: the project directory is given, its public/ is served; only index.php ever runs, any other .php is refused; Vite's build/ is cached for a year.",
     "public", true, {"index.php"}, true, false, kSourceBackups,
     {{"/build/", "public, max-age=31536000, immutable"}}, {}, "", "", {}, "/storage", {}, {"/login", "/cp/auth/login"}},
    // Drupal: many entry points (index.php, core/install.php, update.php); what its
    // .htaccess protects is refused natively, since .htaccess is never read.
    {"drupal", "Drupal: the project directory is given, its web/ is served when present; PHP runs where Drupal's own .htaccess lets it (a script directly in the root, autoload.php excepted, or directly in /core/, and the statistics front controller), any other .php below a directory is refused, missing paths reach index.php (also below sites/default/files, where Drupal makes image-style derivatives and aggregated css/js on first request), vendor/ is never answered, and what Drupal's .htaccess protects is refused natively.",
     "web", false, {"index.php"}, true, true, kDrupalSource,
     {{"/core/lib/", nullptr}, {"/core/includes/", nullptr}, {"/node_modules/", nullptr}, {"/sites/default/files/", nullptr, true}},
     {"/sites/default/settings.php", "/sites/default/settings.local.php", "/sites/default/default.settings.php",
      "/sites/default/services.yml", "/sites/default/default.services.yml", "/composer.json", "/composer.lock",
      "/web.config", "/update.php.bak", "/autoload.php", "/package.json", "/package-lock.json", "/yarn.lock",
      "/sites/default/settings.txt", "/sites/default/settings.old", "/sites/default/settings.php.txt", "/sites/default/settings.php.old",
      "/sites/default/settings.local.txt", "/sites/default/settings.local.old", "/sites/default/settings.local.php.txt",
      "/sites/default/settings.local.php.old", "/sites/default/services.txt", "/sites/default/services.old",
      "/sites/default/services.yml.txt", "/sites/default/services.yml.old"},
     "https://www.drupal.org/download-latest/tar.gz", "https://ftp.drupal.org/files/projects/drupal-{version}.tar.gz",
     {"/sites/default/settings.php", "/sites/default/settings.local.php", "/sites/default/services.yml"},
     // vendor/ (the tarball's, below the served root) never answered, whatever it holds: Drupal denies it
     // whole (drupal/core-vendor-hardening writes vendor/.htaccess, "Require all denied"); a shield until
     // 2026-12-22, which served composer/installed.json, every package with its version.
     "/sites/default/files", {"/vendor/"}, {"/user/login"},
     // Drupal's .htaccess: "Allow access to PHP files in /core (like authorize.php or install.php)",
     // the statistics front controller (10.5), any other PHP below a directory refused; its two
     // test front controllers stay closed here.
     {"/", "/core/"}, {"/core/modules/statistics/statistics.php"}},
    // WordPress: any .php runs (wp-login.php, wp-admin/*, wp-cron.php, plugin endpoints),
    // pretty permalinks fall back to index.php, nothing under uploads or wp-includes is
    // ever executed and their files are cacheable (modestly: WordPress versions assets by
    // query string). The credentials file is never an entry point; readme.html and
    // license.txt, which name the installed version, are not served either (the first
    // thing a vulnerability scanner reads; every hardening guide blocks them); the
    // wp-content drop-ins (db.php, advanced-cache.php, object-cache.php) only make sense
    // inside WordPress's own bootstrap and are never fetched over HTTP.
    {"wordpress", "WordPress: any .php runs, pretty permalinks reach index.php, nothing under wp-content/uploads or wp-includes ever executes, wp-admin/includes and wp-includes/theme-compat are never answered (WordPress's hardening guide); wp-config.php with its common copies (wp-config.txt, wp-config.old, wp-config.php.txt, wp-config.php.old), readme.html and license.txt (the version fingerprint) and the wp-content drop-ins (db.php, advanced-cache.php, object-cache.php) are never answered.",
     "", false, {"index.php"}, true, true, kSourceBackups,
     // wp-admin's css/, js/ and images/ hold WordPress's own static files (the login page loads
     // them, so finalize_site keeps them open when /wp-admin is restricted): nothing runs there.
     {{"/wp-content/uploads/", "public, max-age=604800"}, {"/wp-includes/", "public, max-age=2592000"},
      {"/wp-admin/css/", nullptr}, {"/wp-admin/js/", nullptr}, {"/wp-admin/images/", nullptr}},
     {"/wp-config.php", "/wp-config-sample.php", "/readme.html", "/license.txt",
      "/wp-content/db.php", "/wp-content/advanced-cache.php", "/wp-content/object-cache.php",
      "/wp-config.txt", "/wp-config.old", "/wp-config.php.txt", "/wp-config.php.old"},
     "https://wordpress.org/latest.tar.gz", "https://wordpress.org/wordpress-{version}.tar.gz",
     {"/wp-config.php"}, "/wp-content/uploads",
     // WordPress's hardening guide (developer.wordpress.org/advanced-administration/security/
     // hardening): "RewriteRule ^wp-admin/includes/ - [F,L]" and "^wp-includes/theme-compat/ - [F,L]".
     {"/wp-admin/includes/", "/wp-includes/theme-compat/"}, {"/wp-login.php", "/xmlrpc.php"}},
    // Grav (flat-file CMS; 2026-09-23 live report: run on the borrowed drupal preset, its
    // logs/grav.log named a backup archive under backup/ that held the admin account and
    // the signing salt, and both were served). Only index.php runs; logs/, backup/, cache/,
    // bin/, tests/ and tmp/ are never answered, whatever they hold (Grav's own recipe denies
    // the directories, not endings); system/ and vendor/ serve assets only; user/ serves
    // images, css, js and uploads while pages, accounts and configuration stay private, the same
    // for each site of a multisite below user/env/, whose own three private directories are
    // refused whole (Grav's recipe opens avatars and public media there; a location has no wildcard).
    {"grav", "Grav: the Grav directory is given and served; only index.php runs; logs/, backup/, cache/, bin/, tests/, tmp/, webserver-configs/, user/config/ and the config/, accounts/ and data/ of each site below user/env/ are never answered; system/, vendor/ and user/ serve their assets only (no yaml, md, json, twig, php or scripts), user/accounts/ avatar images only and user/data/ public media only, and images/ and assets/ never serve scripts, so pages, accounts, configuration and data stay private (Grav's user-folder-exposure guidance).",
     "", false, {"index.php"}, true, false, kSourceBackups,
     {{"/system/", nullptr, false, &kGravSystemDeny},
      {"/vendor/", nullptr, false, &kGravSystemDeny},
      {"/user/", nullptr, false, &kGravUserDeny},
      {"/user/accounts/", nullptr, false, nullptr, &kGravAvatars},  // user/'s patterns reach below these two
      {"/user/data/", nullptr, false, nullptr, &kGravPublicMedia},
      {"/images/", nullptr, true, &kGravScripts},
      {"/assets/", nullptr, true, &kGravScripts}},
     {"/LICENSE.txt", "/composer.json", "/composer.lock", "/nginx.conf", "/web.config", "/htaccess.txt", "/CHANGELOG.md",
      "/README.md", "/CONTRIBUTING.md", "/CODE_OF_CONDUCT.md", "/SECURITY.md", "/user/config/security.yaml"},
     "https://getgrav.org/download/core/grav-admin/latest", "https://getgrav.org/download/core/grav-admin/{version}",
     {"/user/config/security.yaml"}, "/user/pages",
     {"/logs/", "/backup/", "/cache/", "/bin/", "/tests/", "/tmp/", "/webserver-configs/", "/user/config/",
      "/user/env/*/config/", "/user/env/*/accounts/", "/user/env/*/data/"}, {"/admin"}},
};

const PhpPreset* php_preset(const std::string& app) {
    for (const auto& p : kPhpPresets)
        if (app == p.name) return &p;
    return nullptr;
}

// The shield a path lies strictly below, the longest shield directory it starts with: a location at the
// shield's own path replaces it.
const Shield* nearest_shield(const PhpPreset& p, std::string_view path) {
    const Shield* owner = nullptr;
    for (const Shield& sh : p.shields) {
        const std::size_t n = std::strlen(sh.path);
        if (path.size() > n && path.starts_with(sh.path) && (!owner || n > std::strlen(owner->path))) owner = &sh;
    }
    return owner;
}

std::string preset_names() {
    std::string out;
    for (const auto& p : kPhpPresets) out += std::string(out.empty() ? "" : ", ") + "\"" + p.name + "\"";
    return out + ", \"proxy\", \"rails\", \"redmine\", \"django\", \"wagtail\", \"node\", \"laravel-rust\", \"laravel-go\" or \"static\"";
}

// A preset's own rule for the successful answers of a directory it serves from disk (docs/headers.md 4.3):
// each field a `default`, so a file gets it and an application's own stands; a location's add_headers
// until alpha.161, which -t --explain printed nowhere a rule is.
HeaderRule preset_rule(std::string_view dir, std::vector<std::pair<std::string, std::string>> fields) {
    HeaderRule r;
    r.path = std::string(dir.size() > 1 && dir.ends_with('/') ? dir.substr(0, dir.size() - 1) : dir);
    r.success_only = true;
    r.fallback = std::move(fields);
    r.preset = true;
    return r;
}

// An ending as a `refuse` pattern: ".sql" is "*.sql", "~" is "*~", "/composer.json" (a file of that
// name) is "composer.json"; below one directory when `dir` is given: "/user/**/*.yaml".
std::string ending_pattern(const std::string& ending, const std::string& dir = {}) {
    const std::string name = ending.front() == '/' ? ending.substr(1) : "*" + ending;
    return dir.empty() ? name : dir + "**/" + name;
}

// A location as a load error names it: its path, its kind, and the file of a root addition.
std::string location_name(const LocationConfig& l) {
    return l.path + (l.exact ? " (exact)" : l.suffix ? " (suffix)" : "") + (l.origin.starts_with("root:") ? " in " + l.origin.substr(5) : "");
}

// Whether an exact or suffix location names .php files, in any case and with trailing dots ("/x.php." is
// x.php on the systems that drop them).
bool names_php(const LocationConfig& l) {
    const std::size_t end = l.path.find_last_not_of('.');
    const std::string_view name = std::string_view(l.path).substr(0, end == std::string::npos ? 0 : end + 1);
    return (l.exact || l.suffix) && name.size() >= 4 && Headers::iequals(name.substr(name.size() - 4), ".php");
}

// A site that runs PHP: its `php` table, or a location that has a .php run.
bool site_runs_php(const SiteConfig& site) {
    return site.php.configured || std::any_of(site.locations.begin(), site.locations.end(), [](const LocationConfig& l) {
               return names_php(l) ? l.kind == HandlerKind::fastcgi || l.kind == HandlerKind::cgi : l.kind == HandlerKind::fastcgi && !l.exact && !l.suffix;
           });
}

// The .php no location of the site runs: a suffix location that answers 404, after the ones that run, the
// shape a managed site's entry_points render. Not where a .php location for every directory decides already.
void deny_other_php(SiteConfig& site, const std::string& origin) {
    if (std::any_of(site.locations.begin(), site.locations.end(),
                    [](const LocationConfig& l) { return l.suffix && l.script_dir.empty() && Headers::iequals(l.path, ".php"); }))
        return;
    LocationConfig other;
    other.path = ".php";
    other.suffix = true;
    other.root = site.root;
    other.index = site.index;
    other.hidden_files = site.hidden_files;
    other.symlinks_deny = site.symlinks_deny;
    other.try_files = parse_try_files({"=404"});
    other.handler = "deny";
    other.origin = origin;
    site.locations.push_back(std::move(other));
}

}  // namespace


void apply_preset(SiteConfig& site, const std::string& where) {
    site.preset_headers.clear();
    if (site.app.empty() || site.app == "static") return;
    auto refuse_pattern = [&](const std::string& text) {
        if (std::any_of(site.refuse.patterns.begin(), site.refuse.patterns.end(), [&](const RefusePattern& o) { return o.preset && o.text == text; })) return;
        RefusePattern p;
        if (const std::string why = refuse::compile(text, p); !why.empty()) fail(where + ": the " + site.app + " preset: " + why);
        p.preset = true;
        site.refuse.patterns.push_back(std::move(p));
        if (site.refuse.patterns.size() > refuse::kMaxInAll)  // a site's own ending run as a script is a pattern for each of the preset's shields
            fail(where + ": the site's refuse patterns, the " + site.app + " preset's and one for each ending the site runs below each directory where the preset "
                         "runs nothing are more than " + std::to_string(refuse::kMaxInAll) + ": give the site fewer patterns or fewer suffix locations that run something");
    };
    for (const std::string& text : preset_patterns(site.app)) refuse_pattern(text);
    // Whether the site wrote a location where the preset has one: the site's replaces the preset's. A
    // prefix or suffix one with nothing but its path is refused: its one effect would be the preset's
    // location gone, with what that runs or falls back to (the alpha.162 report's F1).
    auto has = [&](const std::string& path, bool exact, bool suffix) {
        for (const auto& l : site.locations)
            if ((suffix ? Headers::iequals(l.path, path) : l.path == path) && l.exact == exact && l.suffix == suffix) {  // an ending in any case
                if (l.path_only && !l.exact)
                    throw LocationError(l.origin, where + ": the location " + location_name(l) + " holds nothing but its path, and the " + site.app +
                                                      " preset has a location of its own there, which it would replace (agensio -t --explain "
                                                      "without it prints what that does): remove it, or write what the location does there "
                                                      "(docs/configuration.md 6)");
                return true;
            }
        return false;
    };
    auto fcgi_location = [&](std::string path, bool exact, bool suffix) {
        LocationConfig loc;
        loc.path = std::move(path);
        loc.exact = exact;
        loc.suffix = suffix;
        loc.root = site.root;
        loc.index = site.index;
        loc.try_files = site.try_files;
        loc.hidden_files = site.hidden_files;
        loc.symlinks_deny = site.symlinks_deny;
        loc.handler = "fastcgi";
        loc.kind = HandlerKind::fastcgi;
        loc.fastcgi = site.php;
        loc.methods = kFcgiMethods;
        loc.allow = allow_header(kFcgiMethods);
        loc.origin = "preset:" + site.app;
        loc.fastcgi.params_prefix = FcgiHandler::prebuild_params(site, loc);
        return loc;
    };
    if (proxy_app(site.app)) {
        // Everything to the origin(s) named on the site; a hand-written "/" location wins,
        // and other locations (static assets from disk, a second service) coexist. `rails`
        // routes the same way; what it adds is its tasks (services/tasks.*) and its
        // credential files (preset_secrets).
        if (!site.proxy.configured) fail(where + ": app = \"" + site.app + "\" needs upstream = \"http://host:port\" on the site");
        if (!has("/", false, false)) {
            LocationConfig loc;
            loc.path = "/";
            loc.root = site.root;
            loc.index = site.index;
            loc.hidden_files = site.hidden_files;
            loc.symlinks_deny = site.symlinks_deny;
            loc.handler = "proxy";
            loc.kind = HandlerKind::proxy;
            loc.proxy = site.proxy;
            loc.methods = kFcgiMethods;
            loc.allow = allow_header(kFcgiMethods);
            loc.origin = "preset:" + site.app;
            site.locations.push_back(std::move(loc));
        }
        if (binary_app(site.app) && !has("/build/", false, false)) {
            // The built frontend from disk (docs/design-site-operations.md 28.2): what `npm run build` wrote to
            // public/build/, every name a browser asks for carrying its content's hash, so a year and immutable
            // as for Laravel PHP's /build/ (manifest.json is read by the binary from disk, never by a browser).
            // A file that is not there is a 404 from agensio; the application never sees these requests.
            LocationConfig loc;
            loc.path = "/build/";
            loc.root = site.root + "/public";
            loc.index = {};
            loc.hidden_files = false;  // a dot segment is 404
            loc.symlinks_deny = true;  // nothing outside public/ through a link someone put there
            loc.try_files = parse_try_files({"$uri", "=404"});
            loc.origin = "preset:" + site.app;
            site.locations.push_back(std::move(loc));
            site.preset_headers.push_back(preset_rule("/build/", {{"Cache-Control", "public, max-age=31536000, immutable"}}));
        }
        if (python_app(site.app)) {
            // Gunicorn serves no files: collectstatic's output and the uploads come from disk
            // here, or the admin has no stylesheet (2026-09-28 Wagtail report). The project
            // directory is the root, so /static/x is <root>/static/x, where the settings agensio
            // writes put STATIC_ROOT and MEDIA_ROOT. A missing file is a 404, never the
            // application's.
            auto served = [&](const char* path, std::vector<std::pair<std::string, std::string>> headers) {
                if (has(path, false, false)) return false;  // a hand-written location wins, and its path is the site's
                LocationConfig loc;
                loc.path = path;
                loc.root = site.root;
                loc.index = {};
                loc.hidden_files = false;  // a dot segment is 404 (.env, .git)
                loc.symlinks_deny = true;  // nothing outside the project through a link someone put there
                loc.try_files = parse_try_files({"$uri", "=404"});
                loc.origin = "preset:" + site.app;
                site.locations.push_back(std::move(loc));
                site.preset_headers.push_back(preset_rule(path, std::move(headers)));
                return true;
            };
            // A name that carries its content's hash (collectstatic with ManifestStaticFilesStorage,
            // Wagtail's default: base.85e6f9d19e42.css, twelve hex digits of its MD5) never changes
            // content: a year and immutable, a pattern rule ranked before the directory's. Any other
            // name is revalidated after five minutes (ETag, 304), so an upgrade reaches browsers
            // (2026-09-28 report: every file was pinned for a year); a plain Django project keeps
            // StaticFilesStorage, whose names never change.
            if (served("/static/", {{"Cache-Control", "public, max-age=300"}})) {
                static const linre::Regex django_hashed = [] {
                    linre::Regex re;
                    rewrite::compile_path_pattern(kDjangoHashed, "path", re);
                    return re;
                }();
                HeaderRule hashed = preset_rule(kDjangoHashed, {{"Cache-Control", "public, max-age=31536000, immutable"}});
                hashed.regex = true;
                hashed.pattern = django_hashed;
                site.preset_headers.push_back(std::move(hashed));
            }
            // Uploads are the visitors' and the editors' files on the site's own origin: never
            // sniffed into another type, and no script in an uploaded HTML or SVG page runs
            // (script-src 'none'), nor can a form in one post anywhere. Not `sandbox`: a
            // browser's PDF viewer refuses a sandboxed document.
            served("/media/", {{"X-Content-Type-Options", "nosniff"},
                               {"Content-Security-Policy", "script-src 'none'; form-action 'none'; base-uri 'none'"}});
        }
        return;
    }
    if (!site.php.configured)
        fail(where + ": app = \"" + site.app + "\" needs php = { socket = \"...\" } on the site");
    const PhpPreset& preset = *php_preset(site.app);

    // A static location the preset adds: the site's root and policies.
    auto static_location = [&](std::string path) {
        LocationConfig loc;
        loc.path = std::move(path);
        loc.root = site.root;
        loc.index = site.index;
        loc.hidden_files = site.hidden_files;
        loc.symlinks_deny = site.symlinks_deny;
        loc.origin = "preset:" + site.app;
        return loc;
    };
    if (site.try_files.empty())
        site.try_files = preset.front_controller ? parse_try_files({"$uri", "$uri/", "/index.php?$query_string"})
                                                 : parse_try_files({"$uri", "$uri/", "=404"});
    // What runs: every .php through FastCGI, or the front controller alone.
    const bool site_php = has(".php", false, true);  // the site's own .php location decides .php itself
    if (preset.any_php) {
        if (!site_php) {
            if (preset.php_dirs.empty()) {
                site.locations.push_back(fcgi_location(".php", false, true));
            } else {
                for (const char* dir : preset.php_dirs) {
                    LocationConfig l = fcgi_location(".php", false, true);
                    l.script_dir = dir;
                    site.locations.push_back(std::move(l));
                }
            }
        }
        for (const char* e : preset.entries)
            if (!has(e, true, false)) site.locations.push_back(fcgi_location(e, true, false));
    } else if (!has("/index.php", true, false)) {
        site.locations.push_back(fcgi_location("/index.php", true, false));
    }
    // Where only some .php run (the front controller alone, or the scripts directly in some directories,
    // by the preset's locations or the site's own), any other .php answers 404 wherever it lies. Before
    // 2026-12-22 only the preset's own locations refused .php, so a .php below a static location the
    // site wrote (/docs/x.php) was sent as its source.
    deny_other_php(site, "preset:" + site.app);
    if (!has("/", false, false)) {
        LocationConfig root = static_location("/");
        root.try_files = site.try_files;
        site.locations.push_back(std::move(root));
    }
    // Shielded directories: the site's files served (and cached when asked), a missing one answered here.
    for (const Shield& sh : preset.shields) {
        if (has(sh.path, false, false)) continue;
        LocationConfig loc = static_location(sh.path);
        if (sh.allow) loc.allow_suffixes = *sh.allow;  // media alone below it (Grav's user/accounts, user/data)
        // A shield that falls back: the file when it exists (fast, static), else the front
        // controller with the query string, which is what generates it (Drupal's image
        // styles with their itok, aggregated css/js after a cache rebuild; 2026-09-20: a
        // deleted derivative was a 404 from us for ever).
        loc.try_files = parse_try_files(sh.fallback && preset.front_controller ? std::vector<std::string>{"$uri", "/index.php?$query_string"}
                                                                                : std::vector<std::string>{"$uri", "=404"});
        site.locations.push_back(std::move(loc));
        if (sh.cache) site.preset_headers.push_back(preset_rule(sh.path, {{"Cache-Control", sh.cache}}));
    }
    // Nothing runs below a shield, an ending the site's own location runs included (a .cgi, a .php of the
    // site's own where the preset runs named scripts alone).
    for (const Shield& sh : preset.shields)
        for (const LocationConfig& l : site.locations)
            if (l.suffix && l.kind != HandlerKind::static_ && !l.origin.starts_with("preset:") && (l.script_dir.empty() || l.script_dir.starts_with(sh.path)))
                refuse_pattern(ending_pattern(l.path, sh.path));
    // A static prefix location the site wrote below a directory that serves certain endings alone (Grav's
    // user/accounts/, user/data/) serves those alone too, unless it names its own or the site wrote its
    // own location at that directory, which took the subtree (docs/design-preset-keys.md 3). What the
    // preset refuses needs no such rule: a pattern covers its paths whoever wrote the location.
    auto preset_at = [&](std::string_view path) {
        for (const auto& l : site.locations)
            if (l.path == path && !l.exact && !l.suffix) return l.origin == "preset:" + site.app;
        return false;
    };
    for (auto& loc : site.locations) {
        if (loc.exact || loc.suffix || loc.kind != HandlerKind::static_ || loc.origin.starts_with("preset:") || !loc.allow_suffixes.empty()) continue;
        const Shield* owner = nearest_shield(preset, loc.path);
        if (owner && owner->allow && preset_at(owner->path)) loc.allow_suffixes = *owner->allow;
    }
    // Locations the preset created inherit the site's try_files decided above.
    for (auto& loc : site.locations)
        if (loc.origin == "preset:" + site.app && loc.kind == HandlerKind::fastcgi && loc.try_files.empty())
            loc.try_files = site.try_files;
}

// Whether the site's `php` will serve a FastCGI handler: a PHP preset, or a hand-written
// location with handler = "fastcgi" that names no socket of its own. Only then does `user`
// derive a pool. A proxied or static site with a user gets none: the account owns the files
// (and, behind app = "proxy", runs the application), nothing tells `agensio pools` to write
// a php-fpm pool for a Rails site, and health has no PHP directory to look for (2026-09-26
// live report: php_tmp_missing at error severity and pools_stale on a Rails site).
bool runs_php(const toml::table& t, const SiteConfig& site) {
    if (php_preset(site.app)) return true;
    if (auto arr = t["location"].as_array())
        for (auto& node : *arr)
            if (auto* lt = node.as_table()) {
                if (to_lower((*lt)["handler"].value_or(std::string())) != "fastcgi") continue;
                auto* ft = (*lt)["fastcgi"].as_table();
                if (!ft || !ft->contains("socket")) return true;
            }
    return false;
}

// A PHP version as the runtimes name it: major.minor, digits only ("8.4", "8.10").
bool php_version_text(std::string_view v) {
    const std::size_t dot = v.find('.');
    return dot != std::string_view::npos && dot > 0 && dot + 1 < v.size() && v.find('.', dot + 1) == std::string_view::npos &&
           std::all_of(v.begin(), v.end(), [](char c) { return c == '.' || (c >= '0' && c <= '9'); });
}

// A pool's name: the account and 8 hex digits of the domain (FNV-1a, 32 bits), short and stable, as a
// unix socket's path holds 107 bytes and a domain may have 253 (docs/design-php-versions.md 5).
std::string pool_name(const std::string& user, std::string_view domain) {
    std::uint32_t h = 0x811c9dc5u;
    for (const char c : domain) {
        h ^= static_cast<unsigned char>(c);
        h *= 0x01000193u;
    }
    char hex[9];
    std::snprintf(hex, sizeof hex, "%08x", static_cast<unsigned>(h));
    return "agensio-" + user + "-" + hex;
}

// A value written into a pool file holds no control character: php-fpm's INI reader ends a directive
// at a line break or a carriage return and reads what follows as directives of its own, a section too,
// in a file its master loads as root (the memory-safety review of 2026-11-19, N8).
static bool pool_text_ok(std::string_view text) {
    for (unsigned char c : text)
        if (c < 0x20 || c == 0x7f || c == '\'') return false;  // ini_text (services/pools.cpp) quotes a path with it
    return true;
}

// The pool keys of `php = { ... }` for a site with `user` (docs/design-per-site-users.md).
// Without `php.socket` the pool is agensio's to generate: the socket, the state directory
// and the FastCGI sizing follow from the user, which is what makes a site's isolation one
// line of configuration. `php_handler` is runs_php(): without one there is nothing to pool.
void parse_pool(const toml::table* php, const fs::path& base_dir, const Config& cfg, SiteConfig& site,
                const std::string& project_root, const std::string& where, bool php_handler) {
    PhpPool& pool = site.pool;
    static constexpr const char* kKeys[] = {"children", "version", "max_requests", "memory_limit",
                                            "max_execution_time", "max_input_time", "pm", "open_basedir", "extra"};
    bool any = false;
    if (php)
        for (const char* k : kKeys) any = any || php->contains(k);
    if (site.user.empty()) {
        if (any) fail(where + ".php: pool keys (children, pm, ...) need 'user' on the site");
        return;
    }
    if (!php_handler) {
        if (any) fail(where + ".php: pool keys (children, pm, ...) need a PHP handler: a PHP app preset or a location with handler = \"fastcgi\"");
        return;
    }
    if (php) {
        const std::string w = where + ".php";
        auto count = [&](const char* key, unsigned& target, std::int64_t lo, std::int64_t hi) {
            if (auto v = (*php)[key].value<std::int64_t>()) {
                if (*v < lo || *v > hi) fail(w + "." + key + " out of range");
                target = static_cast<unsigned>(*v);
            }
        };
        count("children", pool.children, 1, 10000);
        count("max_requests", pool.max_requests, 0, 1000000);
        count("max_execution_time", pool.max_execution_time, 0, 86400);
        count("max_input_time", pool.max_input_time, 0, 86400);
        pool.version = (*php)["version"].value_or(std::string());
        if (!pool.version.empty() && !php_version_text(pool.version))
            fail(w + ".version must be a PHP version as major.minor (\"8.4\"), not \"" + pool.version + "\"");
        if (!pool.version.empty()) pool.version_from = "site";
        // A size as every other here, or PHP's "-1" for none, kept as PHP reads it: of "512MB" it made 128 MB.
        if (const auto limit = (*php)["memory_limit"]; limit.value<std::int64_t>() == -1 || limit.value<std::string>() == "-1") pool.memory_limit = "-1";
        else if (limit) pool.memory_limit = php_size(size_node(limit, 0, (w + ".memory_limit").c_str()));
        pool.pm = to_lower((*php)["pm"].value_or(pool.pm));
        if (pool.pm != "static" && pool.pm != "dynamic" && pool.pm != "ondemand")
            fail(w + ".pm must be \"static\", \"dynamic\" or \"ondemand\"");
        for (const auto& text : string_list((*php)["open_basedir"], (w + ".open_basedir").c_str())) {
            if (!pool_text_ok(text)) fail(w + ".open_basedir: an entry holds a control character or a single quote, which the pool file cannot carry");
            pool.open_basedir.push_back(resolve(base_dir, text).string());
        }
        for (const auto& [k, v] : headers_of((*php)["extra"].as_table(), w + ".extra"))  // same shape: name = "value"
            pool.extra.emplace_back(k, v);
        for (const auto& [k, v] : pool.extra)
            if (k.find_first_of("[]=\n") != std::string::npos || v.find('\n') != std::string::npos)
                fail(w + ".extra: bad key or value '" + k + "'");
    }
    // A pool per site (docs/design-php-versions.md 3, 5): its name, its own tmp/ and sessions/, its version
    // (the site's, else the server's default, else the newest installed) in its socket's name.
    const std::string domain = site.server_names.empty() ? std::string() : site.server_names.front();
    pool.name = pool_name(site.user, domain);
    // A catch-all's or a wildcard's directory without the '*' a shell would expand: '_', which no host name holds.
    pool.state_dir = cfg.state_dir + "/" + site.user + "/php/" + (domain.starts_with('*') ? "_" + domain.substr(1) : domain);
    if (!pool_text_ok(project_root) || !pool_text_ok(pool.state_dir))
        fail(where + ": its root or its state directory holds a control character or a single quote, which its php-fpm pool file cannot carry");
    if (pool.open_basedir.empty())
        pool.open_basedir = {project_root, pool.state_dir + "/tmp", pool.state_dir + "/sessions"};
    if (site.php.configured) return;  // an existing pool: nothing generated, the socket is theirs
    if (pool.version.empty()) {
        pool.version = cfg.php_version.empty() ? cfg.php_newest : cfg.php_version;
        pool.version_from = pool.version.empty() ? "" : cfg.php_version.empty() ? "newest" : "server";
    }
    pool.generated = true;
    pool.socket = cfg.pools_run + "/" + pool.name + (pool.version.empty() ? "" : "-" + pool.version) + ".sock";
    if (pool.socket.size() > 107)
        fail(where + ": its php-fpm socket " + pool.socket + " is " + std::to_string(pool.socket.size()) +
             " bytes, more than the 107 a unix socket's path holds; choose a shorter server.pools_run or account name");
    std::string err;
    if (!parse_fcgi_address("unix:" + pool.socket, site.php.address, err)) fail(where + ": " + err);
    site.php.addresses = {site.php.address};
    site.php.configured = true;
    // Keep-alive sized so kept connections cannot pin every child (C3a), unless set by hand: a child
    // holding a kept connection takes no other, so the workers together must hold no more
    // connections than the pool has children. Not for an ondemand pool: php-fpm forks one child per
    // event on its socket, so connections opened together waited in the backlog until read_timeout
    // (the alpha.66 report). Not with fewer children than workers either: every worker holds one
    // connection at least, and those beyond the children waited the same way.
    const unsigned workers = cfg.workers ? cfg.workers : available_cpus();
    if (!php || !php->contains("keep_conn")) site.php.options.keep_conn = pool.pm != "ondemand" && pool.children >= workers;
    if (!php || !php->contains("max_connections")) site.php.options.max_connections = std::max(1u, pool.children / workers);
}


// "h2", "h1", "h2c" (Caddy's names; "http/1.1" accepted for "h1") into the flags a listener
// takes: what TLS offers through ALPN in order, and whether plain listeners take the
// HTTP/2 preface. Shared by [server] protocols and a site's own list.
static void resolve_protocols(std::vector<std::string>& protocols, bool& h2, bool& h2c, bool& h3, bool& hq, std::string& alpn_wire,
                              const std::string& where) {
    h2 = h2c = h3 = hq = false;
    alpn_wire.clear();
    if (protocols.empty()) fail(where + " must list at least \"h1\"");
    for (std::string& p : protocols) {
        if (p == "http/1.1") p = "h1";  // the ALPN identifier, accepted as an alias
        if (p == "h2") h2 = true;
        else if (p == "h2c") h2c = true;
        else if (p == "h3") h3 = true;  // QUIC on the TLS listener's port; the TCP ALPN list stays h2 and http/1.1
        else if (p == "hq-interop") hq = true;  // the interop runner's protocol over QUIC, test builds only
        else if (p != "h1") fail(where + ": \"" + p + "\" is not one of \"h1\", \"h2\", \"h2c\", \"h3\"");
        const std::string_view alpn = p == "h2" ? "h2" : p == "h1" ? "http/1.1" : "";
        if (!alpn.empty()) alpn_wire.push_back(static_cast<char>(alpn.size())), alpn_wire.append(alpn);
    }
#ifndef AGENSIO_HAS_QUIC
    if (h3 || hq) fail(where + ": \"h3\" needs a build with OpenSSL 3.5 or later on Linux (this one has no QUIC)");
#endif
#ifndef AGENSIO_INTEROP
    if (hq) fail(where + ": \"hq-interop\" is the QUIC interop runner's protocol and needs a build with -DAGENSIO_INTEROP=ON");
#else
    if (hq && !h3) fail(where + ": \"hq-interop\" goes with \"h3\"");
#endif
}

// Root additions (2026-10-02, docs/design-site-operations.md 20): a file in an include whose
// top level says `site = "<domain>"` holds [[location]] tables for that site, merged before
// its preset expands so they count as hand-written and win at their path. It is root's
// freedom on a site the control plane manages (which regenerates the managed file and never
// touches this one), so it must be a regular file owned by the owner of the main
// configuration file (root in production) and writable by nobody else. What one in the server's
// own folder may say: check_additions_file.
struct RootAdditions {
    toml::table table;
    fs::path file;
    std::string site, label;
    bool owners = false;  // Included::owners
    bool used = false;
    bool failed = false;  // a [[location]] of it did not load: its site's file names it (Config::HeldBack::additions)
};

// An included file: its text and whose it is, both of one descriptor, so that another file put at the path meanwhile
// changes neither. `owners`: the main configuration owner's word, as the main file is (docs/configuration.md 11): a regular
// file (no link) of that owner, writable by nobody else, in a folder that nobody else can change. The file alone proves
// nothing: whoever can write the folder, for sites.d the server's account, can rename a file of root's into it whose
// lines are its own, a site's .env (0.1.0-alpha.176). On Windows every file is the owner's.
struct Included {
    std::string text;
    bool read = false;  // false: not readable, no regular file or above kSiteFileMax
    bool link = false;
    unsigned uid = 0, mode = 0;
    bool owners = false;
};

#ifndef _WIN32
// `folder`: rootpath::safe_path of the file's own, and then the file is opened there.
Included read_included(const fs::path& file, const fs::path& folder, unsigned owner) {
    Included f;
    const fs::path path = folder.empty() ? file : folder / file.filename();
    f.uid = owner;  // until it is seen
    rootpath::Fd in(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW));
    f.link = !in && errno == ELOOP;
    if (f.link) in = rootpath::Fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    struct stat st {};
    if ((in ? ::fstat(in.get(), &st) : ::stat(path.c_str(), &st)) != 0) return f;
    f.uid = st.st_uid;  // of one that cannot be read too: whose it is decides what it may stop
    f.mode = st.st_mode;
    if (!in || !S_ISREG(st.st_mode)) return f;
    f.owners = !folder.empty() && !f.link && f.uid == owner && (f.mode & (S_IWGRP | S_IWOTH)) == 0;
    f.read = rootpath::read_text(in, kSiteFileMax, f.text);
    return f;
}
#else
Included read_included(const fs::path& file, const fs::path&, unsigned) {
    Included f;
    std::ifstream in(file, std::ios::binary);
    f.text.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    f.read = static_cast<bool>(in);
    f.owners = true;
    return f;
}
#endif

// Its folder is not asked: an additions file stands beside the managed file, in the server's sites.d. What one gives there
// the server's account could write in the site's own file, and a site of root's it makes that account's (parse_site).
void check_additions_file(const Included& f, const fs::path& file, const fs::path& main_file, unsigned owner, const std::string& label) {
#ifndef _WIN32
    if (f.link) fail(label + ": a root additions file must be a regular file, not a symlink");
    if (f.uid != owner)
        fail(label + ": a root additions file must belong to the owner of " + main_file.filename().string() + " (uid " + std::to_string(owner) +
             "), this one is uid " + std::to_string(f.uid) + "'s: only root extends a managed site this way; chown it, or remove it");
    if (f.mode & (S_IWGRP | S_IWOTH))
        fail(label + ": a root additions file must not be writable by its group or by others (" + change_command(file, "", "0644") + ")");
#else
    (void)f, (void)file, (void)main_file, (void)owner, (void)label;
#endif
}

// What a root additions file holds, said with each of its errors that a key or a table of the site
// would explain: there `site` is a string, so a [[site.response_headers]] pasted in is a TOML error.
constexpr std::string_view kAdditionsHold = "a root additions file holds site = \"<domain>\" and [[location]] tables only";

// A TOML error of a root additions file that a table or a key of the site explains, where `site` is a
// string: a header ([[site.x]], [site]) says so itself ("cannot redefine existing string 'site.x' as
// array-of-tables", the line after it named), a dotted key (site.x = 1) names no key, so its line is
// read. Any other error is TOML's words alone (the alpha.163 report's F6: a missing ']' got the
// explanation too).
static bool site_table_error(std::string_view description, std::string_view text, std::size_t line) {
    if (description.find("existing string 'site") != std::string_view::npos) return true;
    std::size_t at = 0;
    for (std::size_t n = 1; n < line; ++n) {
        at = text.find('\n', at);
        if (at == std::string_view::npos) return false;
        ++at;
    }
    std::string_view l = text.substr(at, text.find('\n', at) - at);
    l.remove_prefix(std::min(l.find_first_not_of(" \t"), l.size()));
    return l.starts_with("site.");
}

RootAdditions parse_root_additions(toml::table tbl, const Included& in, const fs::path& file, const fs::path& main_file, unsigned owner) {
    RootAdditions a;
    a.file = file;
    a.owners = in.owners;
    a.label = file.filename().string();
    check_one_line(tbl, a.label);
    a.site = to_lower(tbl["site"].value_or(std::string()));
    if (a.site.empty()) fail(a.label + ": site = \"<domain>\" names the managed site these [[location]] tables extend");
    for (const auto& [k, v] : tbl) {
        const std::string key(k.str());
        if (key != "site" && key != "location")
            fail(a.label + ": " + std::string(kAdditionsHold) + ", not '" + key + "' (a [[site]] goes in a file of its own)");
    }
    if (tbl.contains("location") && !tbl["location"].is_array_of_tables()) fail(a.label + ": 'location' must be an array of tables ([[location]])");
    check_additions_file(in, file, main_file, owner, a.label);
    a.table = std::move(tbl);
    return a;
}

// [[site.access]] (2026-10-07, docs/configuration.md 19): who may fetch a path by client
// address. Unknown keys are refused, since a misspelt one would leave the path open.
void parse_access(const toml::node_view<const toml::node>& n, const Config& cfg, SiteConfig& site, const std::string& where) {
    const auto* arr = n.as_array();
    if (!arr) fail(where + ": 'access' must be an array of tables ([[site.access]])");
    std::size_t idx = 0;
    for (const auto& node : *arr) {
        const std::string w = where + " [[access]] #" + std::to_string(++idx);
        const auto* t = node.as_table();
        if (!t) fail(w + ": each [[site.access]] must be a table");
        for (const auto& [k, v] : *t) {
            const std::string_view key = k.str();
            if (key != "path" && key != "match" && key != "allow" && key != "mode")
                fail(w + ": unknown key '" + std::string(key) + "' (path, match, allow, mode); a misspelt key would leave the path open");
        }
        AccessRule r;
        const auto path = (*t)["path"].value<std::string>();
        if (!path) fail(w + ".path is required: the path the rule covers, such as \"/wp-admin\", or \"/\" for the whole site");
        if (const std::string why = check_access_path(*path); !why.empty()) fail(w + ".path: " + why);
        r.path = *path;
        if (const auto m = (*t)["match"].value<std::string>()) {
            if (*m == "exact") r.exact = true;
            else if (*m != "prefix") fail(w + ".match must be \"prefix\" (the path and everything below it) or \"exact\" (this path, and the script run with path info)");
        } else if (t->contains("match")) {
            fail(w + ".match must be a string");
        }
        if (!r.exact && r.path.size() > 1 && r.path.back() == '/') r.path.pop_back();  // "/admin/" covers what "/admin" does
        if (const auto m = (*t)["mode"].value<std::string>()) {
            if (*m == "report") r.report = true;
            else if (*m != "enforce") fail(w + ".mode must be \"enforce\" (refuse with 403) or \"report\" (log who would be refused, refuse nobody)");
        } else if (t->contains("mode")) {
            fail(w + ".mode must be a string");
        }
        const auto* allow = (*t)["allow"].as_array();
        if (!allow) fail(w + ".allow is required: addresses and ranges (\"203.0.113.7\", \"2001:db8:5::/64\"), named sets (\"@office\") or [\"any\"]");
        if (allow->empty()) fail(w + ".allow is empty: an empty list is not \"everyone\" or \"no one\" here; name the addresses, or [\"any\"]");
        for (const auto& e : *allow) {
            const auto text = e.value<std::string>();
            if (!text) fail(w + ".allow: every entry is a string");
            if (const std::string why = access_entry(*text, cfg, r.allow, r.any); !why.empty()) fail(w + ".allow: " + why);
            r.allow_text.push_back(*text);
        }
        if (r.any && r.allow_text.size() > 1) fail(w + ".allow: \"any\" admits everyone, so it stands alone");
        if (r.allow.size() > 64)
            fail(w + ".allow: " + std::to_string(r.allow.size()) + " addresses and ranges once the sets are expanded, at most 64; a longer list belongs in the firewall (docs/configuration.md 18)");
        for (const auto& o : site.access)
            if (o.exact == r.exact && o.path.size() == r.path.size() && access::iequal_prefix(o.path, r.path))
                fail(w + ": a second rule for " + r.path + (r.exact ? " (exact)" : "") + "; one rule per path");
        site.access.push_back(std::move(r));
    }
    if (site.access.size() > 32) fail(where + ": " + std::to_string(site.access.size()) + " access rules, at most 32");
}

// `refuse` (2026-10-08, core/refuse.hpp, docs/configuration.md 6b): path patterns the site
// answers 404 whichever location would serve them. A bad pattern is refused with what it
// would have meant, so a translation from another server's syntax can be corrected.
void parse_refuse(const toml::node_view<const toml::node>& n, SiteConfig& site, const std::string& where) {
    if (!n.is_array()) fail(where + ".refuse must be a list of path patterns, such as [\"/vendor/\", \"*.yaml\", \"/ext/*/Resources/Private/\"]");
    for (const auto& text : string_list(n, (where + ".refuse").c_str())) {
        RefusePattern p;
        if (const std::string why = refuse::compile(text, p); !why.empty()) fail(where + ".refuse: " + why);
        const auto same = [&](const RefusePattern& o) { return o.text == p.text; };
        if (std::none_of(site.refuse.patterns.begin(), site.refuse.patterns.end(), same)) site.refuse.patterns.push_back(std::move(p));
    }
    if (site.refuse.patterns.size() > refuse::kMaxPatterns)
        fail(where + ".refuse: " + std::to_string(site.refuse.patterns.size()) + " patterns, at most " + std::to_string(refuse::kMaxPatterns));
}

// What to do about a pattern in the way: the site's own is the site's to change, a preset's is not
// (docs/design-refusals.md, decision 2), unless the site has its own copy of the preset (section 10), which
// stands on app = "php" and so keeps what that one refuses.
std::string refuse_advice(const SiteConfig& site, const RefusePattern& p) {
    if (!p.preset) return "name what to refuse more narrowly";
    std::string out = "what the " + site.app + " preset refuses stays refused whatever the site adds; to answer there, ";
    if (copyable_preset(site.app)) {
        const std::vector<std::string> base = preset_patterns("php");
        if (std::find(base.begin(), base.end(), p.text) == base.end())
            out += "a managed site takes its own copy of the preset (site_update's from_preset, agensio ctl site-update --from-preset " + site.app +
                   ") and leaves that pattern out of its rules.refuse; a site file is written ";
        else out += "write the site ";
    } else out += "write the site ";
    return out + (proxy_app(site.app) ? "on app = \"proxy\" with the refuse lines" : "without app, from the lines") + " agensio -t --explain prints, less that pattern";
}

// The pattern that refuses every path a rule or location for `path` takes, or null: the path itself
// and, for one that takes a subtree, any path below it.
const RefusePattern* refused_whole(const SiteConfig& site, const std::string& path, bool subtree, std::string& scratch) {
    if (site.refuse.empty()) return nullptr;
    const RefusePattern* own = refuse::decide(site, path, scratch);
    return own && (!subtree || refuse::decide(site, path.back() == '/' ? path + "x" : path + "/x", scratch)) ? own : nullptr;
}

// A location of the site's for one path or one ending that `refuse` covers can never answer (docs/design-refusals.md
// 9): a preset's refusal the site meant to lift, or two lines of its own that say opposite things. The site's
// locations only (a preset's are its own patterns' business), and not a deny, which agrees. A directory's is taken
// and told (ending_notices).
void check_covered_locations(const SiteConfig& site, const std::string& where) {
    if (site.refuse.empty()) return;
    std::string scratch;
    for (const LocationConfig& l : site.locations) {
        if (l.handler == "deny" || l.origin.starts_with("preset:") || (!l.exact && !l.suffix)) continue;
        const RefusePattern* p = nullptr;
        if (l.exact) p = refuse::decide(site, l.path, scratch);
        else
            for (const RefusePattern& r : site.refuse.patterns)
                if (!p && r.ending && refuse::segment_matches(r.tail.front(), l.path)) p = &r;
        if (p)
            throw LocationError(l.origin, where + ": the location " + location_name(l) + " can never answer: " + (p->preset ? "the " + site.app + " preset's " : "") +
                                              "refuse '" + p->text + "' refuses every path it takes; " + refuse_advice(site, *p) + ", or remove the location");
    }
}

// A location for .php files says what answers them (the owner's decision, 2026-12-22): without `handler` it
// is a static one, and a forgotten line sent every script as its source, the database password with it.
// Sending the source is still one line, handler = "static". One that serves nothing sends nothing.
void check_php_handlers(const SiteConfig& site, const std::string& where) {
    for (const LocationConfig& l : site.locations) {
        if (!l.no_handler || !names_php(l)) continue;
        if (l.try_files.size() == 1 && l.try_files.front().kind == TryStep::Kind::status) continue;
        throw LocationError(l.origin, where + ": the location " + location_name(l) + " has no handler, and would send " +
                                          (l.exact ? "that script" : "each script it takes") + " as a file, its source: write handler = \"fastcgi\" to run " +
                                          (l.exact ? "it" : "them") + (l.suffix ? ", handler = \"deny\" to answer 404," : "") +
                                          " or handler = \"static\" to send the source on purpose (docs/configuration.md 6)");
    }
}

// A pattern may not refuse what the site serves on purpose: every index of its root, a path its
// try_files sends a miss to (a front controller), or an exact location that runs something
// (an entry point). Checked once the locations are final, so a preset's count too. An index is a list
// of names to try, and a refused one is passed over (StaticHandler::index_lookup), so refuse = ["*.html"]
// beside index = ["index.php", "index.html"] says what it means (the owner, 2026-12-23: an error until then).
void check_refuse_conflicts(const SiteConfig& site, const std::string& where) {
    if (site.refuse.empty()) return;
    std::string scratch;
    auto check = [&](const std::string& path, const std::string& what) {
        if (const RefusePattern* p = refuse::decide(site, path, scratch))
            fail(where + (p->preset ? ": the " + site.app + " preset's refuse '" : ".refuse: '") + p->text + "' refuses " + path + ", " + what + "; " +
                 refuse_advice(site, *p));
    };
    for (const auto& loc : site.locations) {
        if (!loc.exact && !loc.suffix && loc.path == "/" && loc.kind != HandlerKind::proxy && !loc.index.empty()) {
            // A location that runs the index itself takes the first name alone (FcgiHandler::start, CgiHandler::start).
            const auto end = loc.kind == HandlerKind::static_ ? loc.index.end() : loc.index.begin() + 1;
            if (std::all_of(loc.index.begin(), end, [&](const std::string& i) { return refuse::decide(site, "/" + i, scratch); }))
                check("/" + loc.index.front(), end - loc.index.begin() > 1 ? "the site's index, and every other name of the list is refused too" : "the site's index");
        }
        for (const TryStep& step : loc.try_files)
            if (step.kind == TryStep::Kind::fallback) check(step.target, "where try_files sends a path it does not find");
        if (loc.exact && (loc.kind == HandlerKind::fastcgi || loc.kind == HandlerKind::cgi || loc.kind == HandlerKind::proxy))
            check(loc.path, "which the site runs");
    }
}

// [[site.response_headers]] (alpha.89, docs/headers.md 2): the fields a site sets, defaults or
// removes by path. Everything is checked here, once, so no request can carry a field the server
// owns, a line break, a variable or a cache lifetime on an error answer; the rules are then
// resolved per field into nodes (core/response_rules.hpp).
namespace {

// docs/headers.md 2.5: what is set elsewhere, and where. `removable`: remove accepts it (an
// application's own HSTS, Server or cookies may be stripped), set and default never do.
struct OwnedField {
    std::string_view name;
    bool removable;
    std::string_view instead;
    std::string_view instead_remove = {};  // why a remove is refused, when it is not the same reason
};
constexpr OwnedField kOwnedFields[] = {
    {"connection", false, "the server writes the framing fields (HTTP/2 and HTTP/3 forbid the connection ones)"},
    {"keep-alive", false, "the server writes the framing fields (HTTP/2 and HTTP/3 forbid the connection ones)"},
    {"proxy-connection", false, "the server writes the framing fields (HTTP/2 and HTTP/3 forbid the connection ones)"},
    {"te", false, "the server writes the framing fields"},
    {"trailer", false, "the server writes the framing fields"},
    {"transfer-encoding", false, "the server writes the framing fields"},
    {"upgrade", false, "the server writes the framing fields"},
    {"content-length", false, "the server writes the framing fields"},
    {"content-range", false, "the server writes the framing fields"},
    {"content-type", false, "the representation's own fields come from the built-in type table (by file extension) and the cache"},
    {"content-encoding", false, "the representation's own fields come from the built-in type table (by file extension) and the cache"},
    {"etag", false, "the representation's own fields come from the built-in type table (by file extension) and the cache"},
    {"last-modified", false, "the representation's own fields come from the built-in type table (by file extension) and the cache"},
    {"accept-ranges", false, "the representation's own fields come from the built-in type table (by file extension) and the cache"},
    {"age", false, "the representation's own fields come from the built-in type table (by file extension) and the cache"},
    {"date", false, "the server writes Date"},
    {"vary", false, "the representation's own fields come from the built-in type table (by file extension) and the cache"},
    // A remove broke agensio's own redirects (the review of 2026-10-14, D1): a directory without its
    // slash and a [[site.redirect]] answer went out as a 301 with no target.
    {"location", false, "a redirect is a [[site.redirect]] rule (docs/redirects.md 5)",
     "agensio's own redirects carry it (a directory without its slash, a [[site.redirect]] answer), and without it a 301 has no target; a redirect is changed with "
     "[[site.redirect]] (docs/redirects.md 5)"},
    {"refresh", false, "a redirect is a [[site.redirect]] rule (docs/redirects.md 5)"},
    {"strict-transport-security", true, "hsts on the site (hsts = \"1y\", or a table) sends it on every HTTPS answer, once, with a checked value; remove is accepted, to strip an application's own"},
    // A remove did nothing while path_check said "removed" (D2): the field is agensio's own.
    {"server", false, "the Server field is [server] server_header",
     "the Server field is agensio's own, on every answer whatever a rule says: [server] server_header = \"\" sends none (root's main file)"},
    {"alt-svc", true, "Alt-Svc comes from [server] protocols and http3.alt_svc: a wrong one sends browsers to another server for the whole origin"},
    {"set-cookie", true, "cookies are the application's: one from a rule could reach a parent domain on a shared host"},
    {"clear-site-data", true, "Clear-Site-Data is the application's: it clears a whole registrable domain's data"},
    {"service-worker-allowed", true, "Service-Worker-Allowed is the application's: it lifts a service worker's path limit"},
    {"www-authenticate", true, "the password protocol is [[site.auth]]"},
    {"proxy-authenticate", true, "the password protocol is [[site.auth]]"},
    {"authentication-info", true, "the password protocol is [[site.auth]]"},
    {"expect-ct", true, "none: obsolete"},
    {"public-key-pins", true, "none: obsolete, and pinning can lock visitors out"},
    {"public-key-pins-report-only", true, "none: obsolete, and pinning can lock visitors out"},
};

bool header_token(std::string_view name) {
    if (name.empty() || name.size() > 128) return false;
    for (const unsigned char c : name)
        if (!(std::isalnum(c) || std::string_view("!#$%&'*+-.^_`|~").find(static_cast<char>(c)) != std::string_view::npos)) return false;
    return true;
}

// RFC 9110 5.5: printable ASCII with inner spaces; no variables (docs/headers.md 2.6).
std::string header_value_problem(std::string_view v) {
    if (v.empty()) return "is empty: to send no such field, name it in remove";
    if (v.size() > 4096) return "is longer than 4 KB";
    if (v.front() == ' ' || v.back() == ' ') return "starts or ends with a space";
    for (const unsigned char c : v)
        if (c < 0x20 || c >= 0x7f) return "holds a control character or a byte outside printable ASCII (RFC 9110 5.5): a line break could start a field of its own";
    if (v.find('$') != std::string_view::npos)
        return "holds a $: response fields are fixed text, with no variables; fields with variables for an origin are proxy = { request_headers }";
    return "";
}

// A Cache-Control (or a field only shared caches read) granting freshness: max-age above 0,
// s-maxage, public, immutable (docs/headers.md 2.4).
bool grants_freshness(std::string_view value) {
    while (!value.empty()) {
        const std::size_t comma = value.find(',');
        std::string_view d = value.substr(0, comma);
        value = comma == std::string_view::npos ? std::string_view() : value.substr(comma + 1);
        while (!d.empty() && d.front() == ' ') d.remove_prefix(1);
        while (!d.empty() && d.back() == ' ') d.remove_suffix(1);
        const std::size_t eq = d.find('=');
        const std::string name = to_lower(std::string(d.substr(0, eq)));
        std::string_view arg = eq == std::string_view::npos ? std::string_view() : d.substr(eq + 1);
        if (!arg.empty() && arg.front() == '"' && arg.back() == '"' && arg.size() >= 2) arg = arg.substr(1, arg.size() - 2);
        if (name == "public" || name == "immutable" || name == "s-maxage") return true;
        if (name == "max-age" && arg.find_first_not_of('0') != std::string_view::npos) return true;
    }
    return false;
}

// One origin or "*" (docs/headers.md 2.6); "null" is refused apart (the review's D3).
bool cors_origin(std::string_view v) {
    if (v == "*") return true;
    const std::size_t scheme = v.find("://");
    if (scheme == std::string_view::npos || (v.substr(0, scheme) != "https" && v.substr(0, scheme) != "http")) return false;
    const std::string_view authority = v.substr(scheme + 3);
    return !authority.empty() && authority.find_first_of("/?#, @") == std::string_view::npos;
}

// A pattern rule that keeps a file for good (immutable, RFC 8246: the content never changes under this
// name) is for names that carry their content's hash. Where it also takes a name with none, the file's
// old content stays in browsers after a change: the names every site has are asked, in the directory
// the pattern's paths begin with.
void note_pattern_names(SiteConfig& site) {
    linre::Scratch scratch;
    for (const HeaderRule& r : site.response_headers.rules) {
        if (!r.regex) continue;
        bool immutable = false;
        for (const auto* fields : {&r.set, &r.fallback})
            for (const auto& [name, value] : *fields)
                if (Headers::iequals(name, "cache-control"))
                    private_cache::for_each_directive(value, [&](std::string_view d) { immutable = immutable || private_cache::iequal(d, "immutable"); });
        if (!immutable) continue;
        std::string dir = r.pattern.lead("/", rewrite::path_bytes()).bytes;
        dir.resize(dir.rfind('/') + 1);
        for (const char* name : {"app.css", "app.js", "style.min.css", "app.min.js", "index.html", "logo.png", "favicon.ico", "manifest.json", "robots.txt", "service-worker.js"}) {
            if (!r.pattern.test(dir + name, scratch)) continue;
            site.header_notes.emplace_back("header_pattern_plain_name", "the rule for " + r.path + " says immutable, and it takes " + dir + name +
                                                                            ", a name with no content hash in it: browsers keep such a file's old content after it "
                                                                            "changes, for the rule's whole lifetime");
            break;
        }
    }
}

}  // namespace

// `known`: the patterns the load has compiled so far (Config::path_patterns).
void parse_response_headers(const toml::node_view<const toml::node>& n, SiteConfig& site, const std::string& where, rewrite::Patterns* known) {
    const auto* arr = n.as_array();
    if (!arr) fail(where + ": 'response_headers' must be an array of tables ([[site.response_headers]])");
    ResponseRules& rr = site.response_headers;
    std::size_t idx = 0, value_bytes = 0;
    std::vector<std::string> names;  // every field name the site's rules use, lower case
    for (const auto& node : *arr) {
        const std::string w = where + " [[response_headers]] #" + std::to_string(++idx);
        const toml::table* t = node.as_table();
        if (!t) fail(where + ": each [[site.response_headers]] must be a table");
        check_keys(*t, {"[[site.response_headers]]"}, {}, w);
        HeaderRule r;
        const auto path = (*t)["path"].value<std::string>();
        if (!path) fail(w + ".path is required: the path the rule covers, such as \"/assets/\", or \"/\" for the whole site");
        const std::string match = (*t)["match"].value_or(std::string("prefix"));
        if (match != "prefix" && match != "exact" && match != "regex")
            fail(w + ".match must be \"prefix\", \"exact\" or \"regex\": the path and everything below it (whole segments), the path alone, or a pattern of the whole path");
        r.exact = match == "exact";
        r.regex = match == "regex";
        r.path = *path;
        if (r.regex) {
            if (const std::string why = rewrite::compile_path_pattern(*path, "path", r.pattern, known); !why.empty()) fail(w + ": " + why);
        } else {
            if (path->starts_with('^')) fail(w + ".path starts with '^', as a pattern does: a pattern needs match = \"regex\" on its rule");
            if (const std::string why = check_access_path(*path); !why.empty()) fail(w + ".path: " + why);
            if (!r.exact && r.path.size() > 1 && r.path.back() == '/') r.path.pop_back();  // "/assets/" covers what "/assets" does
        }
        const std::string when = (*t)["when"].value_or(std::string("always"));
        if (when != "always" && when != "success") fail(w + ".when must be \"always\" (every answer) or \"success\" (2xx and 304 only)");
        r.success_only = when == "success";
        if (t->contains("endings") && r.regex)
            fail(w + ".endings narrows a prefix or an exact rule; with match = \"regex\" the pattern says the ending itself ('^/fonts/.+\\.woff2$')");
        if (t->contains("endings")) {
            const toml::array* list = (*t)["endings"].as_array();
            if (!list || list->empty())
                fail(w + ".endings must be a list of file endings: endings = [\"svg\"] (the files agensio serves from disk whose name ends so)");
            for (const auto& e : *list) {
                const auto v = e.value<std::string>();
                if (!v) fail(w + ".endings: every entry is a file ending such as \"svg\"");
                std::string end = to_lower(*v);
                if (!end.empty() && end.front() == '.') end.erase(0, 1);
                bool ok = !end.empty() && end.size() <= 16 && end.front() != '.' && end.back() != '.';
                for (const unsigned char c : end) ok = ok && (std::isalnum(c) || c == '.' || c == '-' || c == '_');
                if (!ok) fail(w + ".endings: '" + *v + "' is not a file ending (letters, digits, '.', '-' or '_', at most 16: \"svg\", \"tar.gz\")");
                if (std::find(r.endings.begin(), r.endings.end(), end) == r.endings.end()) r.endings.push_back(end);
            }
            if (r.endings.size() > 16) fail(w + ".endings: at most 16 endings in a rule");
        }
        std::vector<std::pair<std::string, std::string_view>> seen;  // the rule's names, lower case, with their verb
        auto field_name = [&](std::string_view verb, const std::string& name) {
            if (!header_token(name)) fail(w + "." + std::string(verb) + ": '" + name + "' is not a field name (letters, digits and !#$%&'*+-.^_`|~, at most 128)");
            const std::string lower = to_lower(name);
            for (const OwnedField& o : kOwnedFields)
                if (o.name == lower && !(verb == "remove" && o.removable))
                    fail(w + "." + std::string(verb) + ": " + name + " is not a rule's to " + (verb == "remove" ? "remove" : "send") + ": " +
                         std::string(verb == "remove" && !o.instead_remove.empty() ? o.instead_remove : o.instead) + (verb == "remove" ? "; remove takes every other name" : ""));
            for (const auto& [other, other_verb] : seen)
                if (other == lower)
                    fail(w + ": " + name + (other_verb == verb ? " is named twice in " + std::string(verb) : std::string(" is named in two of set, default and remove")) +
                         "; one verb per field in a rule");
            seen.emplace_back(lower, verb);
            if (std::find(names.begin(), names.end(), lower) == names.end()) names.push_back(lower);
        };
        auto field_value = [&](std::string_view verb, const std::string& name, const std::string& value) {
            if (const std::string why = header_value_problem(value); !why.empty()) fail(w + "." + std::string(verb) + ": the value of " + name + " " + why);
            value_bytes += value.size();
            const std::string lower = to_lower(name);
            if ((lower == "cache-control" || private_cache::shared_only_field(lower)) && !r.success_only && grants_freshness(value))
                fail(w + "." + std::string(verb) + ": " + name + " = \"" + value + "\" lets caches keep the answer, which on an error would keep the error too " +
                     "(a 404 kept for a year); give the rule when = \"success\" (2xx and 304 only)");
            if (lower == "expires" && !r.success_only && value != "0")
                fail(w + "." + std::string(verb) + ": Expires lets caches keep the answer, an error too; give the rule when = \"success\" (2xx and 304 only)");
            if (lower == "x-frame-options" && to_lower(value) != "deny" && to_lower(value) != "sameorigin")
                fail(w + "." + std::string(verb) + ": X-Frame-Options must be DENY or SAMEORIGIN (ALLOW-FROM is ignored by every current browser; "
                     "Content-Security-Policy: frame-ancestors names the sites that may frame a page)");
            // "null" is the origin of sandboxed frames, data: URLs and local files, which any page can make
            // its own (the review of 2026-10-14, D3; MDN): with it any site reads these answers, with
            // Allow-Credentials a signed-in visitor's.
            if (lower == "access-control-allow-origin" && value == "null")
                fail(w + "." + std::string(verb) + ": Access-Control-Allow-Origin \"null\" is the origin of sandboxed frames, data: URLs and local files, which any page "
                     "can claim: any site could read these answers (with Allow-Credentials, a signed-in visitor's); name the origin (https://app.example.com), or \"*\" "
                     "for a public answer without credentials");
            if (lower == "access-control-allow-origin" && !cors_origin(value))
                fail(w + "." + std::string(verb) + ": Access-Control-Allow-Origin is one origin (https://app.example.com) or \"*\"; "
                     "several origins are not a rule's (the application answers them, from the request's Origin)");
            if (lower == "x-xss-protection" && value != "0")
                site.header_notes.emplace_back("header_xss_protection", "the rule for " + r.path + " sends X-XSS-Protection: " + value +
                    ": Chrome, Edge and Firefox have no such filter, and where it existed it could be used against pages; send 0, or nothing");
            if (lower == "content-security-policy" && verb == "set" && !site.app.empty() && site.app != "static" && r.endings.empty())  // endings: files only
                site.header_notes.emplace_back("header_csp_set", "the rule for " + r.path + " sets Content-Security-Policy, replacing the policy the " +
                    site.app + " application may send itself (often with nonces or hashes its pages need): use default, so the application's stays");
            // The review of 2026-10-14, D4: nginx's add_header appends, so a translated configuration
            // meant the application's value to stay. Its private, no-store and no-cache do stay, and a
            // cookie's answer goes private (docs/headers.md 2.4); what remains is the page it marks with
            // nothing, or with a shorter lifetime of its own. A static location over the same folder does
            // not keep the rule off the application: a location takes its path as written, a prefix rule in
            // any capitals and without the last slash too (/STATIC/x, /static). endings does.
            if (lower == "cache-control" && verb == "set" && !site.app.empty() && site.app != "static" && r.endings.empty() && private_cache::shared_lifetime(value))
                site.header_notes.emplace_back("header_cache_set", "the rule for " + r.path + " sets Cache-Control: " + value + " also on the " + site.app +
                    " application's answers there" + (r.regex ? "" : ", in any capitals") + ": a page it marks with nothing may be kept by a CDN for that long, also one "
                    "with a signed-in visitor's data; for the files agensio sends alone, name their endings in a prefix rule: endings = [\"css\", \"js\"]; for the "
                    "application's public pages use default, so its own Cache-Control stands");
        };
        bool any = false;
        for (std::string_view verb : {"set", "default"}) {
            if (!t->contains(verb)) continue;
            const toml::table* fields = (*t)[verb].as_table();
            if (!fields) fail(w + "." + std::string(verb) + " must be a table of field names and values: " + std::string(verb) + " = { \"X-Frame-Options\" = \"SAMEORIGIN\" }");
            auto& out = verb == "set" ? r.set : r.fallback;
            for (const auto& [k, v] : *fields) {
                const std::string name(k.str());
                const auto value = v.value<std::string>();
                if (!value) fail(w + "." + std::string(verb) + "." + name + " must be a string");
                field_name(verb, name);
                field_value(verb, name, *value);
                out.emplace_back(name, *value);
                any = true;
            }
        }
        if (t->contains("remove")) {
            const toml::array* list = (*t)["remove"].as_array();
            if (!list) fail(w + ".remove must be a list of field names: remove = [\"X-Powered-By\"]");
            for (const auto& e : *list) {
                const auto name = e.value<std::string>();
                if (!name) fail(w + ".remove: every entry is a field name");
                field_name("remove", *name);
                r.remove.push_back(*name);
                any = true;
            }
        }
        if (!any) fail(w + ": a rule needs set, default or remove");
        // The same field twice at one path and match: which would decide is not written anywhere.
        for (const HeaderRule& o : rr.rules) {
            if (o.exact != r.exact || o.regex != r.regex || (r.regex ? o.path != r.path : !response_rules::same_path(o.path, r.path))) continue;
            // Rules with endings and without are both allowed at one path (the endings one decides for
            // its files); two whose endings meet, or two without, would leave the choice unwritten.
            // Endings meet when a file can have both: the same one, or one inside the other (gz, tar.gz).
            const bool meet = (o.endings.empty() && r.endings.empty()) ||
                              std::any_of(r.endings.begin(), r.endings.end(), [&](const std::string& e) {
                                  return std::any_of(o.endings.begin(), o.endings.end(), [&](const std::string& f) {
                                      return response_rules::ending_within(e, f) || response_rules::ending_within(f, e);
                                  });
                              });
            if (!meet) continue;
            auto names_of = [](const HeaderRule& h) {
                std::vector<std::string> v;
                for (const auto& f : h.set) v.push_back(to_lower(f.first));
                for (const auto& f : h.fallback) v.push_back(to_lower(f.first));
                for (const auto& f : h.remove) v.push_back(to_lower(f));
                return v;
            };
            const auto mine = names_of(r), theirs = names_of(o);
            for (const auto& m : mine)
                if (std::find(theirs.begin(), theirs.end(), m) != theirs.end())
                    fail(w + ": a second rule for " + r.path + (r.exact ? " (exact)" : r.regex ? " (regex)" : "") + (r.endings.empty() ? "" : " and these endings") + " names " + m +
                         "; one rule per field and path");
        }
        rr.rules.push_back(std::move(r));
    }
    if (rr.rules.size() > 64) fail(where + ": " + std::to_string(rr.rules.size()) + " response_headers rules, at most 64");
    if (names.size() > 64) fail(where + ": the response_headers rules name " + std::to_string(names.size()) + " fields, at most 64");
    if (value_bytes > 16384) fail(where + ": the response_headers values come to " + std::to_string(value_bytes) + " bytes, at most 16 KB");
    std::size_t pattern_bytes = 0;
    for (const HeaderRule& r : rr.rules)
        if (r.regex) pattern_bytes += r.pattern.memory();
    if (pattern_bytes > rewrite::kMaxPatternBytes)
        fail(where + ": the response_headers patterns hold " + std::to_string((pattern_bytes + 1023) / 1024) + " KB once compiled, and a site may hold " +
             std::to_string(rewrite::kMaxPatternBytes / 1024) + " KB: shorten their counted repeats ('x{n,m}')");
    note_pattern_names(site);
}

// endings (docs/headers.md 7): an ending agensio never serves as a file on this site is a rule that
// can never apply: PHP or another handler runs those files (a suffix location), or `refuse` answers
// 404 for them. Checked once the preset is expanded.
void check_header_endings(const SiteConfig& site, const std::string& where) {
    for (const HeaderRule& r : site.response_headers.rules)
        for (const std::string& e : r.endings) {
            const std::string dot = "." + e;
            for (const LocationConfig& l : site.locations) {
                if (l.suffix && Headers::iequals(l.path, dot) && l.kind != HandlerKind::static_)
                    fail(where + ": the response_headers rule for " + r.path + " names the ending " + e + ", but agensio never serves ." + e +
                         " files on this site: " + (l.kind == HandlerKind::fastcgi ? "PHP runs them" : "a handler runs them") +
                         "; a rule for those answers has no endings");
            }
            for (const RefusePattern& p : site.refuse.patterns)
                if (p.ending && refuse::segment_matches(p.tail.front(), dot))
                    fail(where + ": the response_headers rule for " + r.path + " names the ending " + e + ", which this site answers 404 for (." + e +
                         " files are refused, never served: " + (p.preset ? "the " + site.app + " preset's " : "") + "refuse '" + p.text + "')");
        }
}

// The rules a site does not write, joined after the written ones (docs/headers.md 4), run once those are
// parsed and checked and again by a preview, which parses proposed ones anew. First the preset's own
// (preset_headers, 4.3), ranked as written rules: a field a written prefix rule without endings names at
// the same path is left out of them, so the site's rule at /build/ decides /build/'s Cache-Control (for a
// preset pattern the directory every path it takes lies in). Then the security baseline (alpha.94): what
// is safe to add to the answers of a site with app without asking, as rules at "/" below every written
// one: Referrer-Policy where the answer has none, nosniff on agensio's own answers (the files and error
// pages it serves; never an application's, where a script sent with the wrong type would stop working),
// X-Powered-By removed; on a static site (and one without app given response_headers_baseline = true)
// no-cache on the HTML files it serves, so a deploy shows at once. A written rule naming one of these
// fields decides instead.
void add_given_rules(SiteConfig& site, const std::string& where) {
    ResponseRules& rr = site.response_headers;
    std::erase_if(rr.rules, [](const HeaderRule& r) { return r.baseline || r.preset; });
    std::vector<HeaderRule> add;
    for (const HeaderRule& given : site.preset_headers) {
        std::string dir = given.path;
        if (given.regex) {
            dir = given.pattern.lead("/", rewrite::path_bytes()).bytes;
            const std::size_t slash = dir.rfind('/');
            dir.erase(slash == std::string::npos || slash == 0 ? std::min<std::size_t>(dir.size(), 1) : slash);
        }
        auto written = [&](const std::string& name) {
            return std::any_of(rr.rules.begin(), rr.rules.end(), [&](const HeaderRule& w) {
                if (w.exact || w.regex || !w.endings.empty() || !response_rules::same_path(w.path, dir)) return false;
                auto is = [&](const std::string& n) { return Headers::iequals(n, name); };
                return std::any_of(w.set.begin(), w.set.end(), [&](const auto& f) { return is(f.first); }) ||
                       std::any_of(w.fallback.begin(), w.fallback.end(), [&](const auto& f) { return is(f.first); }) ||
                       std::any_of(w.remove.begin(), w.remove.end(), is);
            });
        };
        HeaderRule r = given;
        std::erase_if(r.set, [&](const auto& f) { return written(f.first); });
        std::erase_if(r.fallback, [&](const auto& f) { return written(f.first); });
        std::erase_if(r.remove, written);
        if (!r.set.empty() || !r.fallback.empty() || !r.remove.empty()) add.push_back(std::move(r));
    }
    if (site.response_headers_baseline.value_or(!site.app.empty())) {
        std::vector<HeaderRule> base(2);
        base[0].fallback = {{"Referrer-Policy", "strict-origin-when-cross-origin"}};
        base[0].remove = {"X-Powered-By"};
        base[1].fallback = {{"X-Content-Type-Options", "nosniff"}};
        base[1].own_only = true;
        if (site.app.empty() || site.app == "static") {
            HeaderRule html;
            html.success_only = true;
            html.endings = {"html", "htm"};
            html.fallback = {{"Cache-Control", "no-cache"}};
            base.push_back(std::move(html));
        }
        // An SVG opened alone, or framed with <object> or <iframe>, is a document that runs its scripts
        // on the site's origin; in <img> it never does. So the SVG files agensio serves run none (the
        // review of 2026-10-14, D6, with .svgz served so browsers render it): a stored-XSS path closed for
        // an application that lets visitors upload one, as its CSP recipe does (docs/headers.md 3.3).
        HeaderRule svg;
        svg.endings = {"svg", "svgz"};
        svg.fallback = {{"Content-Security-Policy", "script-src 'none'"}};
        base.push_back(std::move(svg));
        for (HeaderRule& r : base) {
            r.path = "/";
            r.baseline = true;
            add.push_back(std::move(r));
        }
    }
    // At most 64 field names with the written rules': the presence test of a resolved set is a bitmask.
    std::vector<std::string> names;
    auto note = [&](const HeaderRule& r) {
        auto one = [&](const std::string& n) {
            if (std::string l = to_lower(n); std::find(names.begin(), names.end(), l) == names.end()) names.push_back(std::move(l));
        };
        for (const auto& f : r.set) one(f.first);
        for (const auto& f : r.fallback) one(f.first);
        for (const auto& f : r.remove) one(f);
    };
    for (const HeaderRule& r : rr.rules) note(r);
    const std::size_t written = names.size();
    for (const HeaderRule& r : add) note(r);
    if (names.size() > 64)
        fail(where + ": the response_headers rules name " + std::to_string(written) + " fields and the preset's own rules and the security baseline " +
             std::to_string(names.size() - written) + " more, at most 64 together; name fewer, or turn the baseline off with response_headers_baseline = false");
    for (HeaderRule& r : add) rr.rules.push_back(std::move(r));
}

// [[site.auth]] (2026-10-08, docs/configuration.md 19b, design section 25). A user file is read
// once per load and shared by every rule that names it; it belongs to the main configuration's
// owner (root), is never writable by group or others and never readable by others, and is
// opened without following a symlink. A build without libxcrypt refuses the rule: a password it
// could not check would leave the path open.
#ifdef AGENSIO_HAS_AUTH
std::shared_ptr<const AuthUserFile> load_auth_users(const fs::path& file, Config& cfg, const std::string& w) {
    const std::string key = file.lexically_normal().string();
    if (const auto it = cfg.auth_files.find(key); it != cfg.auth_files.end()) return it->second;
    const int fd = ::open(key.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);  // a pipe is told below, not waited for
    if (fd < 0)
        fail(w + ".users: cannot open " + key + ": " + std::strerror(errno) + (errno == ELOOP ? " (a symlink is not followed)" : ""));
    struct Closer {
        int fd;
        ~Closer() { ::close(fd); }
    } closer{fd};
    struct stat st {}, main {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) fail(w + ".users: " + key + " is not a regular file");
    if (st.st_mode & (S_IWGRP | S_IWOTH)) fail(w + ".users: " + key + " is writable by group or others; " + change_command(key, "", "640"));
    if (st.st_mode & S_IROTH)
        fail(w + ".users: " + key + " is readable by others, who could guess at its hashes offline; " + change_command(key, "", "640") +
             " (root's, the server's group may read it)");
    if (::stat(cfg.config_path.c_str(), &main) == 0 && st.st_uid != main.st_uid)
        fail(w + ".users: " + key + " belongs to uid " + std::to_string(st.st_uid) + ", not to the owner of " + cfg.config_path.filename().string() +
             " (uid " + std::to_string(main.st_uid) + "): only root keeps the passwords; chown it");
    if (st.st_size > 1024 * 1024) fail(w + ".users: " + key + " is larger than 1 MB");
    std::string text(static_cast<std::size_t>(st.st_size), '\0');
    std::size_t got = 0;
    while (got < text.size()) {
        const ssize_t n = ::read(fd, text.data() + got, text.size() - got);
        if (n <= 0) fail(w + ".users: cannot read " + key);
        got += static_cast<std::size_t>(n);
    }
    static std::atomic<std::uint64_t> next_id{1};
    auto f = std::make_shared<AuthUserFile>();
    f->path = key;
    f->id = next_id.fetch_add(1, std::memory_order_relaxed);
    if (const std::string why = auth::parse_users(text, f->users); !why.empty()) fail(w + ".users: " + key + ", " + why);
    cfg.auth_files[key] = f;
    return f;
}
#endif


void parse_auth(const toml::node_view<const toml::node>& n, Config& cfg, SiteConfig& site, const fs::path& base_dir, const std::string& where) {
#ifndef AGENSIO_HAS_AUTH
    (void)n;
    (void)cfg;
    (void)site;
    (void)base_dir;
    fail(where + ": [[site.auth]] needs a build with authentication (libxcrypt and OpenSSL); this agensio was built without it, and a "
                 "password rule it cannot check is refused rather than left open");
#else
    const auto* arr = n.as_array();
    if (!arr) fail(where + ": 'auth' must be an array of tables ([[site.auth]])");
    std::size_t idx = 0;
    for (const auto& node : *arr) {
        const std::string w = where + " [[auth]] #" + std::to_string(++idx);
        const auto* t = node.as_table();
        if (!t) fail(w + ": each [[site.auth]] must be a table");
        for (const auto& [k, v] : *t) {
            const std::string_view key = k.str();
            if (key != "path" && key != "match" && key != "users" && key != "realm" && key != "skip_for" && key != "open" && key != "plain_http" &&
                key != "credentials")
                fail(w + ": unknown key '" + std::string(key) +
                     "' (path, match, users, realm, skip_for, open, plain_http, credentials); a misspelt key would leave the path open");
        }
        AuthRule r;
        const auto path = (*t)["path"].value<std::string>();
        if (!path) fail(w + ".path is required: the path the password covers, such as \"/wp-admin\", or \"/\" for the whole site");
        if (const std::string why = check_access_path(*path); !why.empty()) fail(w + ".path: " + why);
        r.path = *path;
        if (const auto m = (*t)["match"].value<std::string>()) {
            if (*m == "exact") r.exact = true;
            else if (*m != "prefix") fail(w + ".match must be \"prefix\" (the path and everything below it) or \"exact\" (this path, and the script run with path info)");
        } else if (t->contains("match")) {
            fail(w + ".match must be a string");
        }
        if (!r.exact && r.path.size() > 1 && r.path.back() == '/') r.path.pop_back();
        if (t->contains("open")) {
            const auto o = (*t)["open"].value<bool>();
            if (!o) fail(w + ".open must be true or false");
            r.open = *o;
        }
        if (const auto u = (*t)["users"].value<std::string>()) {
            if (r.open) fail(w + ": an open rule asks for no password, so it takes no users");
            fs::path file(*u);
            if (file.is_relative()) file = base_dir / file;
            r.users_path = file.lexically_normal().string();
            r.users = load_auth_users(file, cfg, w);
        } else if (t->contains("users")) {
            fail(w + ".users must be a path to a user file");
        } else if (!r.open) {
            fail(w + ".users is required: the user file (name:hash lines, `htpasswd -B` or `mkpasswd -m yescrypt`), or open = true for a path anyone may reach");
        }
        if (const auto realm = (*t)["realm"].value<std::string>()) {
            if (realm->empty() || realm->size() > 64) fail(w + ".realm: 1 to 64 characters");
            for (const unsigned char c : *realm)
                if (c < 0x20 || c == 0x7f || c == '"' || c == '\\') fail(w + ".realm: no quote, backslash or control character");
            r.realm = *realm;
        } else if (t->contains("realm")) {
            fail(w + ".realm must be a string");
        } else {
            r.realm = site.server_names.front() == "*" ? std::string("agensio") : site.server_names.front();
        }
        if (t->contains("skip_for")) {
            const auto* list = (*t)["skip_for"].as_array();
            if (!list) fail(w + ".skip_for must be a list of addresses, ranges or @sets");
            for (const auto& e : *list) {
                const auto text = e.value<std::string>();
                if (!text) fail(w + ".skip_for: every entry is a string");
                bool any = false;
                if (const std::string why = access_entry(*text, cfg, r.skip, any); !why.empty()) fail(w + ".skip_for: " + why);
                if (any) fail(w + ".skip_for: \"any\" would skip the password for everyone; write open = true for a path anyone may reach");
                r.skip_text.push_back(*text);
            }
            if (r.skip.size() > 64) fail(w + ".skip_for: at most 64 addresses and ranges once the sets are expanded");
        }
        if (const auto ph = (*t)["plain_http"].value<std::string>()) {
            if (*ph == "allow") r.plain_http = true;
            else if (*ph != "refuse")
                fail(w + ".plain_http must be \"refuse\" (no password asked over plain HTTP, the default) or \"allow\" (asked anyway: a network you trust)");
        } else if (t->contains("plain_http")) {
            fail(w + ".plain_http must be a string");
        }
        if (const auto c = (*t)["credentials"].value<std::string>()) {
            if (*c == "pass") r.credentials = AuthRule::Credentials::pass;
            else if (*c == "strip") r.credentials = AuthRule::Credentials::strip;
            else fail(w + ".credentials must be \"pass\" (the application sees Authorization) or \"strip\" (it never does)");
        } else if (t->contains("credentials")) {
            fail(w + ".credentials must be a string");
        }
        for (const auto& o : site.auth)
            if (o.exact == r.exact && o.path.size() == r.path.size() && access::iequal_prefix(o.path, r.path))
                fail(w + ": a second rule for " + r.path + (r.exact ? " (exact)" : "") + "; one rule per path");
        site.auth.push_back(std::move(r));
    }
    if (site.auth.size() > 32) fail(where + ": " + std::to_string(site.auth.size()) + " auth rules, at most 32");
#endif
}

// hsts's lifetime: seconds (63072000, also written "63072000"), or a number with s, m, h, d, w or y
// ("2y"); at most `max` seconds (ten years in a site file, the longest any application guide reviewed
// publishes: n8n, Jellyfin; two years through the control plane).
bool duration_seconds(std::string_view text, std::uint64_t max, std::uint64_t& out) {
    if (text.empty()) return false;
    std::uint64_t unit = 1;
    switch (text.back()) {
        case 's': unit = 1; break;
        case 'm': unit = 60; break;
        case 'h': unit = 3600; break;
        case 'd': unit = 86400; break;
        case 'w': unit = 7 * 86400; break;
        case 'y': unit = 365 * 86400; break;
        default: unit = 0;  // digits alone: seconds
    }
    const std::string_view digits = unit ? text.substr(0, text.size() - 1) : text;
    if (!unit) unit = 1;
    if (digits.empty()) return false;
    std::uint64_t v = 0;
    for (const char c : digits) {
        if (c < '0' || c > '9' || v > max) return false;
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
    }
    if (v > max / unit) return false;
    out = v * unit;
    return true;
}

constexpr std::uint64_t kHstsMax = 315360000;  // ten years, a site file's

bool hsts_age(const toml::node_view<const toml::node>& n, std::uint64_t& out) {
    if (auto i = n.value<std::int64_t>()) {
        if (*i < 0 || static_cast<std::uint64_t>(*i) > kHstsMax) return false;
        out = static_cast<std::uint64_t>(*i);
        return true;
    }
    const auto text = n.value<std::string>();
    return text && duration_seconds(*text, kHstsMax, out);
}

// hsts (docs/redirects.md 4): the lifetime itself, written where it is decided (RFC 6797 11.2: a
// deployer sets max-age willfully, never by default): a duration ("1y", "1w") or seconds, 0 telling
// browsers to forget the host's HSTS (6.1.1); a table adds subdomains (includeSubDomains, 6.1.2) and
// names max_age; false decides it off. true, which named no lifetime and meant a year, is refused
// since 0.1.0-alpha.101. The value is built once here, for the writers.
void parse_hsts(const toml::node_view<const toml::node>& n, SiteConfig& site, const std::string& where) {
    const std::string forms = "hsts = \"1y\" (a duration: s, m, h, d, w, y; or seconds, 31536000), hsts = { max_age = \"2y\", subdomains = true }, "
                              "hsts = 0 to have browsers forget it, hsts = \"application\" to leave it to the application (its own field goes out "
                              "unchanged), or hsts = \"none\" for none on any answer (an application's own removed)";
    if (n.is_boolean()) {  // tested by type: toml++'s value<bool>() would take 604800 for true
        if (*n.value<bool>())
            fail(where + ".hsts = true named no lifetime (it meant a year): write the lifetime browsers commit to, hsts = \"1y\" (or \"1w\" first; "
                         "RFC 6797 11.2), or " + forms);
        // false read as a promise of none and left the application's own field through (0.1.0-alpha.104).
        fail(where + ".hsts = false is gone: it sent none of agensio's and let the application's own through, which is now hsts = \"application\"; "
                     "hsts = \"none\" removes the application's too, for none on any answer");
    } else if (n.is_string() && *n.value<std::string>() == "application") {
        site.hsts = SiteConfig::Hsts::application;
    } else if (n.is_string() && *n.value<std::string>() == "none") {
        site.hsts = SiteConfig::Hsts::none;  // none on any answer: an application's own is removed too
        site.tls_fields.strip_hsts = true;
    } else if (n.is_integer() || n.is_string()) {
        if (!hsts_age(n, site.hsts_max_age)) fail(where + ".hsts must be a lifetime at most ten years: " + forms);
        site.hsts = SiteConfig::Hsts::on;
    } else if (const toml::table* t = n.as_table()) {
        check_keys(*t, {"hsts = {}"}, {}, where + ".hsts");
        if (!t->contains("max_age")) fail(where + ".hsts: name max_age, the lifetime browsers commit to: hsts = { max_age = \"2y\", subdomains = true }");
        if (!hsts_age((*t)["max_age"], site.hsts_max_age))
            fail(where + ".hsts.max_age must be seconds (63072000) or a number with s, m, h, d, w or y (\"2y\"), at most ten years; "
                         "0 tells browsers to forget the host's HSTS");
        site.hsts = SiteConfig::Hsts::on;
        if (auto sd = (*t)["subdomains"].value<bool>()) site.hsts_subdomains = *sd;
        else if (t->contains("subdomains")) fail(where + ".hsts.subdomains must be true or false");
    } else {
        fail(where + ".hsts must be " + forms);
    }
    if (site.hsts != SiteConfig::Hsts::on) return;
    site.tls_fields.hsts = "max-age=" + std::to_string(site.hsts_max_age) + (site.hsts_subdomains ? "; includeSubDomains" : "");
    site.tls_fields.h1 = "Strict-Transport-Security: " + site.tls_fields.hsts + "\r\n";
}

// [php.runtimes."X.Y"] (docs/design-php-versions.md 4): a PHP version discovery does not find, named by
// root with its php-fpm's files. Paths absolute; the unit a systemd unit's name (passed to systemctl
// as one argument, never through a shell).
void parse_php_runtimes(const toml::node_view<const toml::node>& n, Config& cfg) {
    const toml::table* php = n.as_table();
    if (!php) fail("'php' must be a table: [php.runtimes.\"8.5\"] fpm = \"/opt/php85/sbin/php-fpm\", conf = ..., pools = ...");
    check_keys(*php, {"[php]"}, {}, "php");
    if (!php->contains("runtimes")) return;
    const toml::table* runtimes = (*php)["runtimes"].as_table();
    if (!runtimes) fail("php.runtimes must be a table of versions: [php.runtimes.\"8.5\"]");
    for (const auto& [k, v] : *runtimes) {
        const std::string version(k.str());
        if (!php_version_text(version)) fail("php.runtimes: '" + version + "' is no version: major.minor, quoted ([php.runtimes.\"8.5\"])");
        const toml::table* t = v.as_table();
        const std::string where = "php.runtimes." + version;
        if (!t) fail(where + " must be a table: fpm, conf, pools, unit, cli");
        check_keys(*t, {"[php.runtimes.VERSION]"}, {}, where);
        auto path = [&](const char* key, bool required) {
            const std::string p = (*t)[key].value_or(std::string());
            if (p.empty() && required) fail(where + ": '" + key + "' is required");
            if (!p.empty() && (p.front() != '/' || p.find("/../") != std::string::npos || p.ends_with("/..")))
                fail(where + "." + key + " must be an absolute path without '..'");
            return p;
        };
        Config::PhpRuntimeConfig r;
        r.version = version;
        r.fpm = path("fpm", true);
        r.conf = path("conf", true);
        r.pools = path("pools", true);
        r.cli = path("cli", false);
        r.unit = (*t)["unit"].value_or(std::string());
        if (!std::all_of(r.unit.begin(), r.unit.end(), [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '@' || c == '.' || c == '_' || c == '-'; }))
            fail(where + ".unit must be a systemd unit's name (letters, digits, @ . _ -)");
        cfg.php_runtimes.push_back(std::move(r));
    }
}

// [[site.redirect]] (docs/redirects.md 5, alpha.82): each rule compiled as it is read; the checks
// across a site's rules wait for check_redirects, once its refuse, access and password rules are in.
void parse_redirects(const toml::array& arr, SiteConfig& site, const std::string& where) {
    std::size_t idx = 0;
    for (const auto& node : arr) {
        const std::string w = where + " [[redirect]] #" + std::to_string(++idx);
        const toml::table* t = node.as_table();
        if (!t) fail(where + ": each [[site.redirect]] must be a table");
        check_keys(*t, {"[[site.redirect]]"}, {}, w);
        RedirectRule r;
        const std::string match = (*t)["match"].value_or(std::string("prefix"));
        if (match != "prefix" && match != "exact") fail(w + ".match must be \"prefix\" (whole segments, the default) or \"exact\"");
        const auto from = (*t)["from"].value<std::string>();
        if (!from) fail(w + ": 'from' is required: the path the rule redirects (\"/old-page\")");
        if (const std::string why = redirect::compile_from(*from, match == "exact", r); !why.empty()) fail(w + ": " + why);
        const auto status = (*t)["status"].value<std::int64_t>();
        if (!status)
            fail(w + ": 'status' is required: 301 or 308 for a page that moved for good, 302 or 307 for now (307 and 308 keep a POST a POST), "
                     "410 for one that is gone");
        if (*status != 301 && *status != 302 && *status != 307 && *status != 308 && *status != 410)
            fail(w + ".status must be 301, 302, 307, 308 or 410");
        r.status = static_cast<int>(*status);
        if (r.status == 410) {
            if (t->contains("to")) fail(w + ": a 410 (gone) has no target; remove 'to'");
            if (t->contains("remainder") || t->contains("query")) fail(w + ": a 410 (gone) has no target, so remainder and query do nothing; remove them");
        } else if (const auto to = (*t)["to"].value<std::string>()) {
            if (const std::string why = redirect::compile_to(*to, r); !why.empty()) fail(w + ": " + why);
        } else {
            fail(w + ": 'to' is required: a path of this site (\"/new\") or an https:// URL (status = 410 for a page that is gone)");
        }
        if (auto rem = (*t)["remainder"].value<std::string>()) {
            if (r.exact) fail(w + ".remainder is for a prefix rule: an exact rule has no rest of the path");
            if (*rem != "keep" && *rem != "drop") fail(w + ".remainder must be \"keep\" (the default) or \"drop\"");
            r.keep_remainder = *rem == "keep";
        } else if (t->contains("remainder")) {
            fail(w + ".remainder must be \"keep\" or \"drop\"");
        }
        r.keep_query = r.params.empty();  // a rule that names the old query's parameters drops it by default
        if (auto q = (*t)["query"].value<std::string>()) {
            if (*q != "keep" && *q != "drop") fail(w + ".query must be \"keep\" or \"drop\"");
            r.keep_query = *q == "keep";
        } else if (t->contains("query")) {
            fail(w + ".query must be \"keep\" or \"drop\"");
        }
        const bool permanent = r.status == 301 || r.status == 308;
        std::uint64_t secs = 86400;  // a mistaken permanent redirect is undone within a day (docs/redirects.md 7)
        bool lifetime = permanent;
        if (t->contains("cache")) {
            if (!permanent) fail(w + ".cache is for a permanent redirect (301, 308): browsers keep no " + std::to_string(r.status) + " anyway");
            if ((*t)["cache"].value<std::string>().value_or("") == "none") lifetime = false;
            else if (!hsts_age((*t)["cache"], secs)) fail(w + ".cache must be a duration (\"1d\", \"30d\", seconds), at most ten years, or \"none\"");
        }
        if (lifetime) r.cache_control = "max-age=" + std::to_string(secs);
        site.redirects.rules.push_back(std::move(r));
        if (site.redirects.rules.size() > redirect::kMaxRules)
            fail(where + ": more than " + std::to_string(redirect::kMaxRules) + " [[site.redirect]] rules (docs/redirects.md 6.3)");
    }
    for (const auto& r : site.redirects.rules)
        if (!r.exact && r.from == "/") site.redirects_all = true;
    redirect::index(site.redirects);
}

// The checks across a site's rules (docs/redirects.md 8), after its other rules are in: refused
// what can never work (the same from twice, rules in a circle, a rule refuse makes unreachable),
// noted what works badly. A rule's target is followed through the site's own rules, ten hops at most.
void check_redirects(SiteConfig& site, const std::string& where) {
    auto& rules = site.redirects.rules;
    if (rules.empty()) return;
    auto described = [](const RedirectRule& r) { return "from = \"" + r.text + "\"" + (r.exact ? " (exact)" : ""); };
    std::set<std::string> seen;
    for (const auto& r : rules) {
        std::vector<std::pair<std::string, std::string>> params = r.params;
        std::sort(params.begin(), params.end());
        std::string key = std::string(r.exact ? "=" : "^") + r.from;
        for (const auto& [n, v] : params) key += "&" + n + "=" + v;
        if (!seen.insert(key).second)
            fail(where + ": two [[site.redirect]] rules have " + described(r) + "; the most specific rule decides, so one of them would never apply");
    }
    std::string scratch;
    for (const auto& r : rules)
        if (const RefusePattern* p = refused_whole(site, r.from, !r.exact, scratch))
            fail(where + ": the [[site.redirect]] rule " + described(r) + " can never apply: " + (p->preset ? "the " + site.app + " preset's " : "") + "refuse '" + p->text +
                 "' answers 404 there first (a refused path is never redirected)");
    // An absolute target names this site only on a port it listens on for that scheme (http://b.test
    // sent to https://b.test:8443 is another listener, not a loop); behind a proxy that holds the
    // certificate (no tls, http = "redirect") https on 443 is the site too.
    auto on_site_port = [&](std::string_view origin) {
        const bool https = origin.starts_with("https://");
        const std::string_view hostport = origin.substr(https ? 8 : 7);
        const std::size_t bracket = hostport.rfind(']'), colon = hostport.rfind(':');
        const std::string port = colon != std::string_view::npos && (bracket == std::string_view::npos || colon > bracket)
                                     ? std::string(hostport.substr(colon + 1))
                                     : std::string(https ? "443" : "80");
        auto has = [&](const std::vector<std::string>& at) {
            for (const auto& a : at)
                if (a.substr(a.rfind(':') + 1) == port) return true;
            return false;
        };
        if (https) return site.tls ? has(site.listen) : (site.http_redirect && port == "443");
        return site.tls ? has(site.http_listen) : has(site.listen);
    };
    std::string loc, path, query;
    for (const auto& start : rules) {
        // A request the rule takes, then its target through the rules again.
        path = start.exact ? start.from : start.from + (start.from.back() == '/' ? "probe" : "/probe");
        query.clear();
        for (const auto& [n, v] : start.params) query += (query.empty() ? "" : "&") + n + "=" + v;
        std::vector<const RedirectRule*> chain;
        const RedirectRule* r = &start;
        while (r) {
            if (std::find(chain.begin(), chain.end(), r) != chain.end() || chain.size() == 10) {
                std::string circle;
                for (const auto* c : chain) circle += described(*c) + " -> ";
                fail(where + ": [[site.redirect]] rules redirect in a circle: " + circle + described(*r) + "; a browser would follow them until it gives up");
            }
            chain.push_back(r);
            std::string next_path, next_query;
            if (!redirect::target_on_site(*r, site.server_names, next_path, next_query) || (!r->origin.empty() && !on_site_port(r->origin))) break;
            redirect::write_location(loc, *r, path, r->keep_query ? std::string_view(query) : std::string_view(), "");
            std::string_view l = loc;
            if (!r->origin.empty()) l.remove_prefix(r->origin.size());
            const std::size_t q = l.find('?'), h = l.find('#');
            if (!redirect::decode(l.substr(0, std::min(q, h)), path)) break;
            query = q == std::string_view::npos ? std::string() : std::string(l.substr(q + 1, h == std::string_view::npos ? std::string_view::npos : h - q - 1));
            r = redirect::match(site.redirects, path, query, false);
        }
        if (chain.size() > 1)
            site.redirect_notes.emplace_back("redirect_chain", "the rule " + described(start) + " sends to a path the rule " + described(*chain[1]) +
                                                                   " redirects again: point it at the final target, one hop for browsers and search engines");
        if (!start.exact && start.from == "/" && !start.keep_remainder && start.status != 410)
            site.redirect_notes.emplace_back("redirect_soft_404", "the rule from = \"/\" sends every page to one address (remainder = \"drop\"): search engines read that as a "
                                                                  "soft 404; send each old address to its new one, and 410 what is gone");
        if (const AccessRule* a = access::rule_for(site, start.from); a && !a->any)
            site.redirect_notes.emplace_back("redirect_under_protection", "the rule " + described(start) + " lies under the access rule for " + a->path +
                                                                              " and answers before it: anyone can see where it sends");
        if (const AuthRule* a = access::auth_rule_for(site, start.from); a && !a->open)
            site.redirect_notes.emplace_back("redirect_under_protection", "the rule " + described(start) + " lies under the password rule for " + a->path +
                                                                              " and answers before it: anyone can see where it sends");
        // Named for a rule that names /.well-known itself; a rule from "/" (a domain that moved) means
        // to leave validation alone, which it does.
        const bool validation = start.from.starts_with("/.well-known") &&
                                (redirect::covers(start, "/.well-known/acme-challenge/x") || redirect::covers(start, "/.well-known/pki-validation/x") ||
                                 start.from.starts_with("/.well-known/acme-challenge/") || start.from.starts_with("/.well-known/pki-validation/"));
        if (validation)
            site.redirect_notes.emplace_back("redirect_skips_validation", "the rule " + described(start) + " covers certificate validation (/.well-known/acme-challenge/, "
                                                                          "/.well-known/pki-validation/): over plain HTTP those are answered before it, over HTTPS it applies");
    }
}

// A text as a TOML value, for what -t --explain prints and the notes quote: a literal string where
// the text allows one (a pattern reads as it was written), else a basic string with its escapes.
// (The quote characters by their codes: the unit test that holds the parser's keys to the reference
// table pairs the quotation marks of this file's text.)
std::string toml_text(std::string_view s) {
    constexpr char quote = 0x22, apostrophe = 0x27, backslash = 0x5c;
    bool plain = s.find(apostrophe) == std::string_view::npos;
    for (const unsigned char c : s) plain = plain && c >= 0x20 && c != 0x7f;
    std::string out;
    if (plain && s.find(backslash) != std::string_view::npos) {
        out.push_back(apostrophe);
        out.append(s);
        out.push_back(apostrophe);
        return out;
    }
    out.push_back(quote);
    for (const unsigned char c : s) {
        if (c == quote || c == backslash) out.push_back(backslash);
        if (c < 0x20 || c == 0x7f) {
            char u[8];
            std::snprintf(u, sizeof u, "%cu%04X", backslash, static_cast<unsigned>(c));
            out += u;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    out.push_back(quote);
    return out;
}

// [[site.rewrite]] (docs/configuration.md 14d, docs/design-rewrite.md 5 and 7): a path of the site
// answered as another path of it, the visitor keeping the address asked for. Each rule is read as
// written and compiled by the rules' own code (core/rewrite.hpp), which says of a rule whatever can
// be said of it by itself; the checks against the site's other rules wait for check_rewrites, once
// its locations, refuse patterns and redirect rules are in.
void parse_rewrites(const toml::array& arr, SiteConfig& site, Config& cfg, const std::string& where) {
    // The keys of the redirect table and of other servers' rules, each with what this table has for it.
    struct Foreign {
        std::string_view key, say;
    };
    static constexpr std::string_view kNoRedirect =
        "a rewrite never answers the visitor, who keeps the address asked for: to send the visitor to another address write a [[site.redirect]] "
        "rule (docs/configuration.md 14b)";
    static constexpr std::string_view kNoFlags =
        "this table has no flags: one rule decides, and its result is not matched against the rules again, so there is nothing to stop and "
        "nothing to repeat (docs/configuration.md 14d); remove the key";
    static constexpr Foreign kForeign[] = {
        {"status", kNoRedirect},
        {"redirect", kNoRedirect},
        {"permanent", kNoRedirect},
        {"r", kNoRedirect},
        {"cache", "a rewrite sends the visitor nothing a browser could keep: 'cache' is a key of [[site.redirect]] (docs/configuration.md 14b)"},
        {"flags", kNoFlags},
        {"flag", kNoFlags},
        {"last", kNoFlags},
        {"break", kNoFlags},
        {"end", kNoFlags},
        {"l", kNoFlags},
        {"pt", kNoFlags},
        {"once", kNoFlags},
        {"repeat", kNoFlags},
        {"qsa", "the request's query follows the rule's own by default (query = \"keep\"); remove the key"},
        {"nc", "a pattern that ignores case starts with (?i); remove the key"},
    };
    auto part = [](const toml::table& t, const char* key, const std::string& w) {
        if (!t.contains(key)) return rewrite::Part::unset;
        const std::string v = t[key].value_or(std::string());
        if (v == "keep") return rewrite::Part::keep;
        if (v == "drop") return rewrite::Part::drop;
        fail(w + "." + key + " must be \"keep\" (the default) or \"drop\"");
    };
    std::size_t idx = 0;
    for (const auto& node : arr) {
        const std::string w = where + " [[rewrite]] #" + std::to_string(++idx);
        const toml::table* t = node.as_table();
        if (!t) fail(where + ": each [[site.rewrite]] must be a table");
        for (const auto& [k, v] : *t) {
            const std::string key = to_lower(std::string(k.str()));
            for (const Foreign& f : kForeign)
                if (key == f.key) fail(w + ": '" + std::string(k.str()) + "': " + std::string(f.say));
        }
        check_keys(*t, {"[[site.rewrite]]"}, {}, w);
        rewrite::Spec spec;
        if (const auto from = (*t)["from"].value<std::string>()) spec.from = *from;
        else
            fail(w + (t->contains("from") ? ".from must be a text" : ": 'from' is required") +
                 ": the path the rule takes (\"/downloads\"), or with match = \"regex\" a pattern for the whole path ('^/downloads/(.*)$')");
        if (t->contains("match")) {
            const std::string m = (*t)["match"].value_or(std::string());
            if (m == "prefix") spec.match = rewrite::Match::prefix;
            else if (m == "exact") spec.match = rewrite::Match::exact;
            else if (m == "regex") spec.match = rewrite::Match::regex;
            else fail(w + ".match must be \"prefix\" (whole segments, the default), \"exact\" or \"regex\" (a pattern for the whole path)");
        }
        if (const auto to = (*t)["to"].value<std::string>()) spec.to = *to;
        else if (!t->contains("to"))
            fail(w + ": 'to' is required: a path of this site (\"/archive\"), or \"unchanged\" for a rule that takes its paths and leaves them as they are");
        else
            fail(w + ".to must be a text: a path of this site (\"/archive\") or \"unchanged\"" +
                 ((*t)["to"].is_boolean() ? "; false and true are no values here: a rule that leaves the path as it is says to = \"unchanged\"" : ""));
        if (t->contains("when")) {
            const std::string when = (*t)["when"].value_or(std::string());
            if (when == "no_file") spec.when = rewrite::When::no_file;
            else if (when != "always")
                fail(w + ".when must be \"always\" (the default: asked for every request, before a location is chosen) or \"no_file\" (asked where "
                         "the location's own lookup for a file or a script comes to its fallback or its 404)");
        }
        spec.remainder = part(*t, "remainder", w);
        spec.query = part(*t, "query", w);
        site.rewrite_specs.push_back(std::move(spec));
    }
    // One compiled set for one list of rules (Config::rewrite_sets): the key is every rule's every
    // field as written, each text with its length before it, so no two lists share a key.
    std::string key;
    for (const rewrite::Spec& s : site.rewrite_specs) {
        key.append(std::to_string(s.from.size())).append(1, ':').append(s.from).append(std::to_string(s.to.size())).append(1, ':').append(s.to);
        key.push_back(static_cast<char>('0' + static_cast<int>(s.match)));
        key.push_back(static_cast<char>('0' + static_cast<int>(s.when)));
        key.push_back(static_cast<char>('0' + static_cast<int>(s.remainder)));
        key.push_back(static_cast<char>('0' + static_cast<int>(s.query)));
    }
    if (const auto kept = cfg.rewrite_sets.find(key); kept != cfg.rewrite_sets.end()) {
        site.rewrites = kept->second;
    } else {
        rewrite::Problem problem;
        site.rewrites = rewrite::build(site.rewrite_specs, problem, &cfg.path_patterns);
        if (!site.rewrites)
            fail(where + (problem.rule == rewrite::Problem::site ? std::string(" [[site.rewrite]]") : " [[rewrite]] #" + std::to_string(problem.rule + 1)) +
                 ": " + problem.message);
        cfg.rewrite_sets.emplace(std::move(key), site.rewrites);
    }
    site.rewrite_always = !site.rewrites->empty(rewrite::When::always);
    site.rewrite_no_file = !site.rewrites->empty(rewrite::When::no_file);
}

// The checks of a site's rewrite rules against its other rules (docs/design-rewrite.md 7), after
// they are in. Refused: an exact or prefix rule no request can reach. Noted (-t, the error log,
// health): what loads and does something its writer may not expect. Everything is asked of the
// rules as compiled, never of what is on the disk.
void check_rewrites(SiteConfig& site, const Config& cfg, const std::string& where) {
    if (!site.rewrites) return;
    site.rewrite_limit = cfg.max_header_size;
    const rewrite::RuleSet& set = *site.rewrites;
    using rewrite::Match;
    using rewrite::When;
    auto described = [&](const rewrite::Rule& r) {
        std::string kind = r.match == Match::exact ? "exact" : r.match == Match::regex ? "regex" : "";
        if (r.when == When::no_file) kind += kind.empty() ? "no_file" : ", no_file";
        return "from = " + toml_text(site.rewrite_specs[r.index].from) + (kind.empty() ? "" : " (" + kind + ")");
    };
    auto at = [&](const rewrite::Rule& r) { return where + " [[rewrite]] #" + std::to_string(r.index + 1); };
    auto note = [&](const char* code, std::string text) { site.rewrite_notes.emplace_back(code, std::move(text)); };
    std::string scratch;
    // A redirect rule takes every path it names: the redirect table is asked first. A no_file rule is
    // still reached where an always rule leads to those paths, which the redirect table is not asked about.
    auto redirected = [&](const rewrite::Rule& r, auto&& takes_all_of) {
        for (const RedirectRule& rr : site.redirects.rules) {
            if (!rr.params.empty() || !takes_all_of(rr)) continue;
            const std::string redirect = "the [[site.redirect]] rule from = \"" + rr.text + "\"" + (rr.exact ? " (exact)" : "");
            if (r.when == When::always)
                fail(at(r) + ": the rule " + described(r) + " can never apply: " + redirect + " answers every path it names first (a redirect comes before a rewrite)");
            note("rewrite_behind_redirect", "the rule " + described(r) + " is not asked for the paths it names as the client sends them: " + redirect +
                                                " answers them first; it is asked only where an always rule leads to them");
            return;
        }
    };
    for (const rewrite::Rule& r : set.rules) {
        if (r.match == Match::regex) continue;
        const bool exact = r.match == Match::exact;
        // refuse covers the rule's whole from: a refused path is refused where it is asked for.
        if (const RefusePattern* p = refused_whole(site, r.from, !exact, scratch))
            fail(at(r) + ": the rule " + described(r) + " can never apply: " + (p->preset ? "the " + site.app + " preset's " : "") + "refuse '" + p->text +
                 "' answers 404 for the paths it names, before any rule is asked");
        redirected(r, [&](const RedirectRule& rr) { return rr.exact ? exact && rr.from == r.from : redirect::covers(rr, r.from); });
    }
    const std::bitset<256>& path_bytes = rewrite::path_bytes();
    linre::Scratch matching;
    // Each kind's patterns and prefix rules, weighed against each other only: the two kinds never compete (5.5).
    for (const When when : {When::always, When::no_file}) {
        const rewrite::Kind& kind = set.of(when);
        const rewrite::Rule* takes_all = nullptr;  // the first pattern of the kind that takes every path
        std::vector<bool> every(kind.pattern_rule.size());
        for (std::size_t p = 0; p < kind.pattern_rule.size(); ++p) {
            const rewrite::Rule& r = set.rules[kind.pattern_rule[p]];
            const linre::Regex& re = kind.patterns[p];
            // A pattern's paths all a redirect rule's: proved on its match table from what every path it
            // takes begins with, whether one is that alone, and the bytes the others go on with; asked
            // only where some rule's path may begin one of its matches, which a covered pattern's must.
            if (std::ranges::any_of(site.redirects.rules, [&](const RedirectRule& rr) { return re.may_begin_with(rr.from); })) {
                const linre::Regex::Lead lead = re.lead("/", path_bytes);
                const bool slash_only = (lead.next & ~std::bitset<256>().set('/')).none();
                redirected(r, [&](const RedirectRule& rr) {
                    if (rr.exact) return lead.ends && lead.next.none() && lead.bytes == rr.from;
                    return redirect::covers(rr, lead.bytes) && (lead.bytes.size() > rr.from.size() || rr.from.back() == '/' || slash_only);
                });
            }
            // A pattern that takes every path, in the words that fit its result. Under no_file that is the
            // usual form and says nothing of itself; a rule of its kind it leaves unasked is named.
            if (takes_all && when == When::no_file) note("rewrite_never_asked", "the rule " + described(r) + " is never asked: the rule " + described(*takes_all) +
                                                                                    " before it takes every path no file answers");
            if ((every[p] = re.takes_all("/", path_bytes))) {
                if (!takes_all) takes_all = &r;
                if (when == When::no_file) {
                } else if (r.unchanged) {
                    note("rewrite_takes_every_path", "the rule " + described(r) + " leaves every path as it is: no pattern after it and no prefix rule is asked");
                } else if (r.spans != 0) {
                    note("rewrite_takes_every_path", "the rule " + described(r) + " takes every path of the site: no pattern after it and no prefix rule is asked");
                } else {
                    note("rewrite_one_answer", "the rule " + described(r) + " takes every path of the site, and every path is answered by the one path " +
                                                   site.rewrite_specs[r.index].to + ": its pages' own stylesheets, scripts and images too");
                }
            }
            // A rule aimed at certificate validation: those paths are never rewritten (6.1). A pattern
            // that takes ordinary paths as well means nothing by them, as a prefix rule from "/" does not.
            if ((re.may_begin_with("/.well-known/acme-challenge/") || re.may_begin_with("/.well-known/pki-validation/")) && !re.may_begin_with("/a"))
                note("rewrite_skips_validation", "the rule " + described(r) + " covers certificate validation (/.well-known/acme-challenge/, "
                                                 "/.well-known/pki-validation/): those paths are never rewritten, they are answered from the site's own files");
            if (re.repeats_empty())
                note("rewrite_empty_repeat", "the rule " + described(r) + " repeats something that can match nothing, as (a*)* does: it takes the paths it describes, "
                                             "but engines differ on such a repeat, so a rule copied from another server may not have meant the same there; "
                                             "write the repeat once");
        }
        // A prefix rule beside a pattern that takes its from or a path below it: the pattern is asked
        // first (5.5). A pattern that takes every path has said so above, or names the rule here.
        for (const std::uint16_t at_rule : kind.prefixes) {
            const rewrite::Rule& pr = set.rules[at_rule];
            if (takes_all && when == When::no_file) {
                note("rewrite_never_asked", "the rule " + described(pr) + " is never asked: the rule " + described(*takes_all) +
                                                " takes every path no file answers, and a pattern is asked before a prefix rule");
                continue;
            }
            const std::string below = pr.from.back() == '/' ? pr.from : pr.from + "/";
            for (std::size_t p = 0; p < kind.pattern_rule.size(); ++p) {
                const linre::Regex& re = kind.patterns[p];
                const bool own = re.test(pr.from, matching), under = re.may_begin_with(below);
                if (!own && !under) continue;
                if (!every[p])
                    note("rewrite_behind_pattern", "the pattern " + toml_text(re.pattern()) + " takes " +
                                                       (own && under ? pr.from + " and paths below it" : own ? pr.from : "paths below " + pr.from) +
                                                       ": where it does, it answers before the prefix rule " + described(pr) +
                                                       " (a pattern is asked before a prefix; an exact rule, or a pattern written first, holds against one)");
                break;
            }
        }
    }
    for (const rewrite::Rule& r : set.rules) {
        if (r.match == Match::regex) continue;
        const bool validation = r.from.starts_with("/.well-known") &&
                                (std::string_view("/.well-known/acme-challenge/x").starts_with(r.from) || std::string_view("/.well-known/pki-validation/x").starts_with(r.from) ||
                                 r.from.starts_with("/.well-known/acme-challenge/") || r.from.starts_with("/.well-known/pki-validation/"));
        if (validation)
            note("rewrite_skips_validation", "the rule " + described(r) + " covers certificate validation (/.well-known/acme-challenge/, "
                                             "/.well-known/pki-validation/): those paths are never rewritten, they are answered from the site's own files");
    }
    // A no_file rule where nothing looks for a file or a script (a site whose locations all proxy, or
    // answer 404 whatever exists): never asked (5.4).
    if (site.rewrite_no_file) {
        bool lookup = false;
        for (const LocationConfig& loc : site.locations)
            lookup = lookup || loc.kind == HandlerKind::fastcgi || loc.kind == HandlerKind::cgi ||
                     (loc.kind == HandlerKind::static_ && loc.handler != "deny" && (!loc.root.empty() || !loc.alias.empty()));
        if (!lookup)
            note("rewrite_no_lookup", "the site's when = \"no_file\" rules are never asked: no location of it looks for a file or a script (each proxies, "
                                      "or answers 404 whatever exists), and only a location's own lookup asks them; when = \"always\" is asked for every request");
    }
    // A rule whose result is one path whatever it matched (a group in its query leaves it so), and which the
    // site's own rules answer 404.
    for (const rewrite::Rule& r : set.rules) {
        if (r.unchanged || (r.match == Match::prefix && r.keep_remainder) ||
            std::any_of(r.path.begin(), r.path.end(), [](const rewrite::Piece& p) { return p.group != 0; }))
            continue;
        std::string result;
        for (const rewrite::Piece& piece : r.path)
            for (const char c : std::string_view(r.path_text).substr(piece.begin, piece.size))
                if (!(c == '/' && !result.empty() && result.back() == '/')) result.push_back(c);
        if (result.empty()) continue;
        std::string why;
        if (const RefusePattern* rp = refuse::decide(site, result, scratch)) {
            why = (rp->preset ? "the " + site.app + " preset's refuse '" : "the refuse pattern '") + rp->text + "' answers 404 there";
        } else {
            const LocationConfig& loc = Router::location(site, result);
            if (loc.kind == HandlerKind::static_ && loc.handler == "deny") why = "the location " + loc.path + " answers 404 whatever exists (handler = \"deny\")";
            else if (refused_request(site, loc, result)) why = "the location " + loc.path + " refuses it by its name (a hidden file, a refused ending)";
        }
        if (!why.empty())
            note("rewrite_result_refused", "the rule " + described(r) + " answers every path it takes as " + result + ", and " + why + ": such a request gets 404");
    }
    // Decision 15: a match's groups are found in one pass for a path of at most 16,384 bytes.
    if (cfg.max_header_size > rewrite::kMaxGroupPath) {
        const rewrite::Rule* first = nullptr;
        std::size_t count = 0;
        for (const rewrite::Rule& r : set.rules)
            if (r.spans != 0 && ++count == 1) first = &r;
        if (first)
            note("rewrite_long_path", "[server] max_header_size is above 16 KB, and the rule " + described(*first) +
                                          (count > 1 ? " and " + std::to_string(count - 1) + " more place" : " places") +
                                          " a group of the path: a path longer than 16,384 bytes that such a rule takes is answered 414 (a rule that places "
                                          "no group goes on at any length)");
    }
}

// http (docs/redirects.md 2, alpha.76): what a request over plain HTTP gets, after tls and hsts. A
// TLS site on port 443 listens on port 80 at the same addresses by default; elsewhere it has no plain
// listener until `http = { listen = [...] }` names one, and its redirect keeps the TLS port.
void parse_http(const toml::table& t, SiteConfig& site, const std::string& where, const Config& cfg) {
    const bool tls = site.tls.has_value();
    std::string mode;  // "" for a TLS site that did not say: redirect where it listens on 443, else off
    std::vector<std::string> listen;
    bool listen_given = false;
    site.http_given = t.contains("http");
    if (!site.http_given) {
        if (!tls) mode = "serve";
    } else if (auto s = t["http"].value<std::string>()) {
        mode = to_lower(*s);
        if (mode != "redirect" && mode != "serve" && mode != "off")
            fail(where + ".http must be \"redirect\", \"serve\", \"off\" or a table: http = { listen = [\"0.0.0.0:8080\"] }");
    } else if (const toml::table* ht = t["http"].as_table()) {
        check_keys(*ht, {"http = {}"}, {}, where + ".http");
        if (!tls)
            fail(where + ".http = { listen }: a site without TLS answers plain HTTP on its own listen addresses; "
                         "use http = \"redirect\" (a proxy in front holds the certificate) or leave it out");
        mode = to_lower((*ht)["mode"].value_or(std::string("redirect")));
        if (mode != "redirect" && mode != "serve") fail(where + ".http.mode must be \"redirect\" (the default) or \"serve\"");
        for (const auto& l : string_list((*ht)["listen"], (where + ".http.listen").c_str())) listen.push_back(normalise_listen(l));
        if (listen.empty()) fail(where + ".http.listen names the plain addresses: http = { listen = [\"0.0.0.0:8080\"] }");
        listen_given = true;
    } else {
        fail(where + ".http must be \"redirect\", \"serve\", \"off\" or a table: http = { listen = [\"0.0.0.0:8080\"] }");
    }
    if (!tls) {
        if (mode == "off") fail(where + ".http = \"off\" on a site without TLS leaves it nothing to answer; give it tls, or remove the site");
        site.http = mode == "redirect" ? SiteConfig::Http::redirect : SiteConfig::Http::serve;
    } else if (mode == "off") {
        site.http = SiteConfig::Http::off;
    } else {
        if (!listen_given) {
            if (site.listen_default) {
                listen = cfg.listen_plain;  // the server's plain addresses beside its TLS ones (1c)
            } else {
                for (const auto& l : site.listen)
                    if (l.ends_with(":443")) listen.push_back(l.substr(0, l.size() - 3) + "80");
            }
            if (listen.empty() && !mode.empty())
                fail(where + ".http = \"" + mode + "\" on a site that listens on no port 443: name the plain addresses, http = { listen = [\"0.0.0.0:8080\"]" +
                     (mode == "serve" ? ", mode = \"serve\"" : "") + " }");
        }
        if (listen.empty()) {
            site.http = SiteConfig::Http::off;  // the default off port 443
        } else {
            site.http = mode == "serve" ? SiteConfig::Http::serve : SiteConfig::Http::redirect;
            for (const auto& l : listen)
                if (std::find(site.listen.begin(), site.listen.end(), l) != site.listen.end())
                    fail(where + ".http.listen: " + display_listen(l) + " is one of the site's TLS addresses; plain HTTP needs an address of its own");
            // The port the redirect names: 443 for the port 80 derived from it, else the first TLS address's
            // (the server's listen_tls may be on another port).
            if (listen_given || site.listen_default) {
                const std::string& first = site.listen.front();
                site.https_port = static_cast<std::uint16_t>(std::stoi(first.substr(first.rfind(':') + 1)));
            }
            site.http_listen = std::move(listen);
        }
    }
    site.http_redirect = site.http == SiteConfig::Http::redirect;
    if (site.http == SiteConfig::Http::serve && site.hsts == SiteConfig::Hsts::on)
        fail(where + ": http = \"serve\" with hsts: HSTS tells browsers to use only HTTPS, which contradicts serving plain HTTP on purpose; "
                     "drop one of them" + std::string(tls ? "" : " (behind a proxy that holds the certificate: http = \"redirect\")"));
}

// One entry of trusted_proxies, the server's or a site's (2026-10-13): an address, a range or an
// [addresses] set; never "any", which would believe every client's forwarded address.
std::string trusted_entry(const std::string& text, const Config& cfg, std::vector<Cidr>& out) {
    if (text == "any") return "'any' would believe every client's forwarded address; name the proxies";
    if (!text.empty() && text[0] == '@') {
        bool any = false;  // a set holds addresses and ranges only
        return access_entry(text, cfg, out, any);
    }
    Cidr c;
    std::string err;
    if (!parse_cidr(text, c, err)) return err + " (an address, a range such as 173.245.48.0/20, or a set such as @cdn)";
    out.push_back(c);
    return "";
}


// mime_types as written in TOML (docs/configuration.md 6c): root's [mime_types] or a site's table.
MimeTypes parse_mime_table(const toml::node_view<const toml::node>& n, const std::string& where, bool site) {
    const toml::table* tbl = n.as_table();
    if (!tbl) fail(where + " must be a table of endings or paths and types: mime_types = { \"sh\" = \"text/plain; charset=utf-8\" }");
    MimeTypes out;
    std::size_t count = 0;
    for (const auto& [k, v] : *tbl) {
        const std::string key(k.str());
        MimeType t;
        t.from = site ? MimeType::From::site : MimeType::From::server;
        if (const auto str = v.value<std::string>()) {
            t.type = *str;
        } else if (const toml::table* e = v.as_table()) {
            // A dotted ending written bare is a TOML table: js.gzip = "..." is js = { gzip = "..." }.
            if (!e->contains("type"))
                fail(where + "." + key + ": a type, or a table { type, encoding }; an ending with a dot is written quoted (\"js.gzip\" = \"...\"), "
                     "else TOML reads it as a table");
            for (const auto& [f, _] : *e)
                if (f.str() != "type" && f.str() != "encoding") fail(where + "." + key + ": an entry takes type and encoding, not '" + std::string(f.str()) + "'");
            t.type = (*e)["type"].value_or(std::string());
            t.encoding = (*e)["encoding"].value_or(std::string());
        } else {
            fail(where + "." + key + ": a type (\"text/plain; charset=utf-8\") or { type = \"image/svg+xml\", encoding = \"gzip\" }");
        }
        if (const std::string why = mime_entry_problem(key, t, site); !why.empty()) fail(where + ": " + why);
        const std::string stored = mime_key(key);
        auto& table = stored[0] == '/' ? out.paths : out.endings;
        if (table.count(stored)) fail(where + ": " + stored + " is named twice (endings are matched in any case, a leading dot dropped)");
        table.emplace(stored, std::move(t));
        if (++count > (site ? 64u : 256u)) fail(where + ": at most " + std::string(site ? "64 entries a site" : "256 entries"));
    }
    return out;
}

// The table a site's locations read: root's, the site's own entries over it; null when neither has any.
std::shared_ptr<const MimeTypes> merged_mime_types(const MimeTypes& server, const MimeTypes& site) {
    if (server.empty() && site.empty()) return nullptr;
    auto m = std::make_shared<MimeTypes>(server);
    for (const auto& [k, v] : site.endings) m->endings[k] = v;
    for (const auto& [k, v] : site.paths) m->paths[k] = v;
    return m;
}

// A lifetime of a day or more, or immutable, without no-store or no-cache: what a single-page fallback's
// shell must never get under another address (docs/headers.md 3.5).
bool long_lifetime(std::string_view value) {
    if (private_cache::restrictions(value, false) & (private_cache::kNoStore | private_cache::kNoCache)) return false;
    bool lasting = false;
    private_cache::for_each_directive(value, [&](std::string_view d) {
        const std::size_t eq = d.find('=');
        const std::string_view name = d.substr(0, eq);
        if (private_cache::iequal(name, "immutable")) lasting = true;
        if ((private_cache::iequal(name, "max-age") || private_cache::iequal(name, "s-maxage")) && eq != std::string_view::npos) {
            std::string_view arg = d.substr(eq + 1);
            if (arg.size() >= 2 && arg.front() == '"' && arg.back() == '"') arg = arg.substr(1, arg.size() - 2);
            std::uint64_t n = 0;
            const auto [ptr, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), n);
            if (ec == std::errc() && ptr == arg.data() + arg.size() && n >= 86400) lasting = true;
            if (ec == std::errc::result_out_of_range) lasting = true;
        }
    });
    return lasting;
}

// The review of 2026-10-14, D8 (docs/headers.md 3.5 and 7): on a site whose try_files falls back to a
// file agensio serves (a single-page application's shell), a long lifetime that reaches a path the
// fallback answers would have browsers and CDNs keep the shell under that address (a mistyped or
// removed bundle, /assets/app.old.js, kept as HTML for a year). A rule matches the path asked for, so
// it reaches the shell's answer under its own path. Noted, never refused: the lifetime may be meant.
void note_cache_over_fallback(SiteConfig& site) {
    if (site.locations.empty()) return;  // a rules-only copy (apply_request's check): the reloaded site's own load notes it
    auto shell = [&](const LocationConfig& loc) -> const TryStep* {  // its fallback to a file agensio serves
        for (const TryStep& st : loc.try_files)
            if (st.kind == TryStep::Kind::fallback && Router::location(site, st.target).kind == HandlerKind::static_) return &st;
        return nullptr;
    };
    auto lasting = [](const std::vector<std::pair<std::string, std::string>>& fields) -> const std::string* {
        for (const auto& [n, v] : fields)
            if ((Headers::iequals(n, "cache-control") || private_cache::shared_only_field(n)) && long_lifetime(v)) return &v;
        return nullptr;
    };
    const std::string fix = "give the directory a location of its own with try_files = [\"$uri\", \"=404\"], so a file missing there is a 404 and "
                            "never the shell (the single-page application recipe; a managed site's rules.cache writes both), or keep the lifetime to a directory that has one";
    for (const HeaderRule& r : site.response_headers.rules) {
        if (r.baseline) continue;
        const std::string* value = lasting(r.set);
        if (!value) value = lasting(r.fallback);
        if (!value) continue;
        const std::string probe = r.regex   ? r.pattern.lead("/", rewrite::path_bytes()).bytes  // the directory every path it takes begins with
                                  : r.exact ? r.path : (r.path == "/" ? std::string("/x") : r.path + "/x");
        const TryStep* fb = shell(Router::location(site, probe));
        if (!fb) continue;
        if (!r.endings.empty()) {
            const std::string name = to_lower(fb->target.substr(fb->target.rfind('/') + 1));
            if (std::none_of(r.endings.begin(), r.endings.end(), [&](const std::string& e) { return name.ends_with("." + e); })) continue;
        }
        site.header_notes.emplace_back("header_cache_over_fallback", "the rule for " + r.path + " sends " + *value + ", and a path there that is no file is answered with " +
                                                                         fb->target + " (try_files): browsers and CDNs would keep that page under the asked address for the rule's lifetime; " + fix);
    }
}

// Root's codings list as the chooser's set and order; a slot not offered is identity, which has()
// never matches.
Codings codings_of(const std::vector<std::string>& names) {
    Codings c;
    std::size_t n = 0;
    for (const std::string& name : names) {
        const Encoding e = name == "zstd" ? Encoding::zstd : name == "br" ? Encoding::br : Encoding::gzip;
        c.add(e);
        c.order[n++] = e;
    }
    for (; n < c.order.size(); ++n) c.order[n] = Encoding::identity;
    return c;
}

// The fields of a response_compression table (docs/design-compression.md 3), the main file's
// [response_compression] or a site's, parsed over `c`: the defaults for the main file, the main
// file's values for a site. A site's codings replaces the list (its order is the point), its
// extra_types adds to the main file's; exclude_paths is a site's alone, "/"-rooted and plain (the
// login_paths rule). A coding the administrator names must be in the build (refused naming the
// package); the main file's default list is trimmed to the build by the caller. On a site, every
// field named sets its bit of `own`, so -t --explain tells the site's values from the server's.
void parse_compression_fields(const toml::table& tt, CompressionConfig& c, const std::string& w, bool site) {
    const auto mine = [&](CompressionConfig::Field f) {
        if (site) c.own = static_cast<std::uint16_t>(c.own | f);
    };
    const auto flag = [&](const char* name, bool& out, CompressionConfig::Field f) {
        if (const auto v = tt[name].value<bool>()) {
            out = *v;
            mine(f);
        } else if (tt.contains(name)) fail(w + "." + name + " must be true or false");
    };
    flag("enabled", c.enabled, CompressionConfig::f_enabled);
    flag("compress_signed_in", c.compress_signed_in, CompressionConfig::f_signed_in);
    flag("compress_event_streams", c.compress_event_streams, CompressionConfig::f_event_streams);
    flag("offload", c.offload, CompressionConfig::f_offload);
    if (tt.contains("codings")) {
        std::vector<std::string> list = string_list(tt["codings"], (w + ".codings").c_str());
        if (list.empty() || list.size() > 3) fail(w + ".codings lists one to three of \"zstd\", \"br\", \"gzip\"");
        for (std::size_t i = 0; i < list.size(); ++i) {
            const std::string& name = list[i];
            if (name != "zstd" && name != "br" && name != "gzip") fail(w + ".codings: \"" + name + "\" is not a coding agensio offers (zstd, br, gzip)");
            for (std::size_t j = 0; j < i; ++j)
                if (list[j] == name) fail(w + ".codings names \"" + name + "\" twice");
            // A coding this binary cannot produce (built without its library): refused here, naming
            // the package, rather than offered and never sent (docs/design-compression.md 3).
            const Encoding e = name == "zstd" ? Encoding::zstd : name == "br" ? Encoding::br : Encoding::gzip;
            if (!coding_built(e))
                fail(w + ".codings names \"" + name + "\", which this agensio was built without; install " + std::string(coding_package(e)) +
                     " and rebuild, or leave it out of the list");
        }
        c.codings = std::move(list);
        c.codings_written = true;
        mine(CompressionConfig::f_codings);
    }
    if (const auto* lv = tt["levels"].as_table()) {
        check_keys(*lv, {"levels = {}"}, {}, w + ".levels");
        const auto level = [&](const char* name, int lo, int hi, int& out) {
            if (const auto n = (*lv)[name].value<std::int64_t>()) {
                if (*n < lo || *n > hi)
                    fail(w + ".levels." + std::string(name) + " must be " + std::to_string(lo) + " to " + std::to_string(hi) +
                         " (higher levels belong to the copies made once, not to answers compressed per request)");
                out = static_cast<int>(*n);
            } else if (lv->contains(name)) fail(w + ".levels." + std::string(name) + " must be an integer");
        };
        level("zstd", 1, 9, c.level_zstd);
        level("br", 1, 6, c.level_br);
        level("gzip", 1, 9, c.level_gzip);
        mine(CompressionConfig::f_levels);
    } else if (tt.contains("levels")) fail(w + ".levels must be a table { zstd = 3, br = 3, gzip = 5 }");
    if (tt.contains("min_size")) {
        c.min_size = size_node(tt["min_size"], c.min_size, (w + ".min_size").c_str());
        if (c.min_size > 1024 * 1024) fail(w + ".min_size must be at most 1MB");
        mine(CompressionConfig::f_min_size);
    }
    if (tt.contains("extra_types")) {
        std::vector<std::string> types = string_list(tt["extra_types"], (w + ".extra_types").c_str());
        if (types.size() > 32) fail(w + ".extra_types: at most 32 types");
        for (std::string& ty : types) {
            ty = to_lower(ty);
            const auto slash = ty.find('/');
            if (ty.empty() || ty.size() > 127 || slash == std::string::npos || slash == 0 || slash == ty.size() - 1 || ty.find(';') != std::string::npos ||
                ty.find(' ') != std::string::npos)
                fail(w + ".extra_types: \"" + ty + "\" is not a media type (type/subtype, no parameters)");
        }
        if (!site) c.extra_types = std::move(types);
        else
            for (std::string& ty : types)  // added to the main file's, each once
                if (std::find(c.extra_types.begin(), c.extra_types.end(), ty) == c.extra_types.end()) c.extra_types.push_back(std::move(ty));
        mine(CompressionConfig::f_extra_types);
    }
    if (tt.contains("exclude_paths")) {
        if (!site)
            fail(w + ".exclude_paths: paths belong to one site; write exclude_paths in that site's response_compression (docs/configuration.md 20)");
        c.exclude_paths = string_list(tt["exclude_paths"], (w + ".exclude_paths").c_str());
        if (c.exclude_paths.size() > compress_exclude::kMaxPaths)
            fail(w + ".exclude_paths: at most " + std::to_string(compress_exclude::kMaxPaths) + " paths");
        for (const std::string& p : c.exclude_paths)
            if (const std::string why = check_exclude_path(p, "enabled = false compresses none of it"); !why.empty()) fail(w + ".exclude_paths: " + why);
        mine(CompressionConfig::f_exclude_paths);
    }
}

// A site's response_compression (docs/design-compression.md 3): true or false (the site's enabled
// alone), or a table naming any field of the main file's [response_compression] plus exclude_paths.
// What the site leaves out comes from the main file; a site without the key follows it whole.
void parse_response_compression(const toml::table& t, SiteConfig& site, const CompressionConfig& server, const std::string& where) {
    site.compression = server;
    site.compression.own = 0;
    if (!t.contains("response_compression")) return;
    const std::string w = where + ".response_compression";
    if (const auto v = t["response_compression"].value<bool>()) {
        site.compression.enabled = *v;
        site.compression.own = CompressionConfig::f_enabled;
        return;
    }
    const auto* tt = t["response_compression"].as_table();
    if (!tt) fail(w + " must be true, false or a table { enabled = true, ... } (docs/configuration.md 20)");
    check_keys(*tt, {"response_compression = {}"}, {}, w);
    parse_compression_fields(*tt, site.compression, w, true);
}

void parse_site(const toml::table& t, const fs::path& base_dir, Config& cfg, const std::string& where, std::vector<RootAdditions>* root_adds = nullptr) {
    check_keys(t, {"[[site]]"}, {"auth", "access", "redirect", "response_headers", "rewrite"}, where);
    SiteConfig site;
    for (auto& n : string_list(t["server_name"], (where + ".server_name").c_str())) {
        if (const std::string why = check_site_name(n); !why.empty()) fail(where + ".server_name: " + why);
        site.server_names.push_back(to_lower(n));
    }
    if (site.server_names.empty()) site.server_names.push_back("*");

    for (auto& l : string_list(t["listen"], (where + ".listen").c_str()))
        site.listen.push_back(normalise_listen(l));

    site.app = to_lower(t["app"].value_or(std::string()));
    if (!site.app.empty() && site.app != "static" && !proxy_app(site.app) && !php_preset(site.app))
        fail(where + ": app must be " + preset_names());
    if (auto r = t["redirect"].value<std::string>()) {
        if (*r == "https")
            fail(where + ".redirect = \"https\" is gone (alpha.76): a TLS site answers plain HTTP itself with a redirect to HTTPS (its http key, "
                         "docs/configuration.md 14). Remove this [[site]] block; behind a proxy that holds the certificate, set http = \"redirect\" "
                         "on the site instead");
        fail(where + ".redirect = \"" + *r + "\" is gone (alpha.82): a whole domain moved is a rule, [[site.redirect]] with from = \"/\", to = \"" + *r +
             "\" and status = 301 (docs/configuration.md 14b)");
    } else if (const toml::array* arr = t["redirect"].as_array()) {
        parse_redirects(*arr, site, where);
    } else if (t.contains("redirect")) {
        fail(where + ": 'redirect' must be an array of tables ([[site.redirect]] with from, to and status)");
    }
    if (const toml::array* arr = t["rewrite"].as_array()) {
        parse_rewrites(*arr, site, cfg, where);
    } else if (t.contains("rewrite")) {
        fail(where + ": 'rewrite' must be an array of tables ([[site.rewrite]] with from and to, docs/configuration.md 14d)");
    }
    auto root = t["root"].value<std::string>();
    if (!root && site.app != "proxy" && !site.redirects_all) fail(where + ": 'root' is required");
    // A proxied site, or one a rule from "/" answers whole, needs no document root: it gets none
    // (the static handler answers 404 for an empty root), never the configuration directory.
    site.root = root ? resolve_root(base_dir, *root, where, cfg.folder_to_come) : std::string();
    // Laravel Rust and Laravel Go take a form with files up to 16 MB (their requests guide): the preset's
    // default, so agensio does not refuse what the application would take (docs/design-site-operations.md 28.2).
    site.max_body_size = size_node(t["max_body_size"], preset_max_body_size(site.app), (where + ".max_body_size").c_str());
    if (auto p = t["project"].value<std::string>()) {
        if (!python_app(site.app)) fail(where + ".project names a Django project's package: it goes with app = \"django\" or \"wagtail\"");
        if (const std::string why = check_project_name(*p); !why.empty()) fail(where + ".project: " + why);
        site.project = *p;
    } else if (t.contains("project")) {
        fail(where + ".project must be a string");
    }
    if (auto e = t["entry"].value<std::string>()) {
        if (!node_app(site.app) && !binary_app(site.app))
            fail(where + ".entry names the file node runs or the application's binary: it goes with app = \"node\", \"laravel-rust\" or \"laravel-go\"");
        if (const std::string why = check_entry(*e, site.app); !why.empty()) fail(where + ".entry: " + why);
        site.entry = *e;
    } else if (t.contains("entry")) {
        fail(where + ".entry must be a string");
    }
    if (t.contains("queue_worker")) {
        if (!t["queue_worker"].is_boolean()) fail(where + ".queue_worker must be true or false");
        if (!binary_app(site.app)) fail(where + ".queue_worker is the queue worker of a Laravel Rust or Laravel Go application: it goes with app = \"laravel-rust\" or \"laravel-go\"");
        site.queue_worker = t["queue_worker"].value_or(false);
    }
    if (t.contains("scheduler")) {
        if (!t["scheduler"].is_boolean()) fail(where + ".scheduler must be true or false");
        if (!binary_app(site.app))
            fail(where + ".scheduler is the scheduler of a Laravel Rust or Laravel Go application (a Laravel site has its own): it goes with app = \"laravel-rust\" or \"laravel-go\"");
        site.scheduler = t["scheduler"].value_or(false);
    }
    if (python_app(site.app) && !site.redirects_all && site.project.empty())
        fail(where + ": app = \"" + site.app + "\" needs project = \"NAME\", the project's Python package (NAME/settings, NAME/wsgi.py)");
    // The paths credentials are posted to, for the fail2ban jail `agensio ctl protection`
    // renders (2026-10-02): on top of the preset's own; never read when serving.
    if (t.contains("login_paths")) {
        if (!t["login_paths"].is_array() && !t["login_paths"].is_string()) fail(where + ".login_paths must be a list of URL paths (\"/login\")");
        for (const auto& p : string_list(t["login_paths"], (where + ".login_paths").c_str())) {
            if (const std::string why = check_login_path(p); !why.empty()) fail(where + ".login_paths: " + why);
            if (std::find(site.login_paths.begin(), site.login_paths.end(), p) == site.login_paths.end()) site.login_paths.push_back(p);
        }
        if (site.login_paths.size() > 16) fail(where + ".login_paths: at most 16 paths");
    }
    // The archives and dumps served on purpose (2026-10-17): health's archives_in_root counts them as
    // accepted; never read when serving.
    if (t.contains("mime_types")) site.mime_types = parse_mime_table(t["mime_types"], where + ".mime_types", true);
    if (t.contains("public_archives")) {
        if (!t["public_archives"].is_array())
            fail(where + ".public_archives must be a list of paths as served from the site's root ([\"/downloads/world.sql.gz\"], a directory ending in \"/\")");
        for (const auto& p : string_list(t["public_archives"], (where + ".public_archives").c_str())) {
            if (const std::string why = check_public_archive(p); !why.empty()) fail(where + ".public_archives: " + why);
            if (std::find(site.public_archives.begin(), site.public_archives.end(), p) == site.public_archives.end()) site.public_archives.push_back(p);
        }
        if (site.public_archives.size() > 64) fail(where + ".public_archives: at most 64 paths");
    }
    const std::string root_given = site.root;  // the project directory (open_basedir starts there)
    site.project_root = root_given;
    if (const PhpPreset* preset = php_preset(site.app)) {
        // The project directory is given; the served root is its public/ or web/ where the
        // application keeps one (Laravel always, Drupal when it is a composer project).
        if (*preset->subdir) {
            std::error_code dec;
            if (preset->subdir_required || fs::is_regular_file(fs::path(site.root) / preset->subdir / "index.php", dec))
                site.root = resolve_root(base_dir, site.root + "/" + preset->subdir, where + " (app = \"" + site.app + "\")", cfg.folder_to_come);
        }
        site.index = preset->index;
    }
    // A plain PHP application that keeps its public files in a directory of the project
    // (2026-10-22): that directory is served, the project stays open_basedir and the install's
    // target, and the directory may be missing until the install fills the project (health:
    // served_dir_missing). One that exists must stay inside the project once resolved.
    if (auto sd = t["served_dir"].value<std::string>()) {
        if (site.app != "php")
            fail(where + ".served_dir names the project's directory that is served: it goes with app = \"php\" (the other PHP presets know their own)");
        if (const std::string why = check_served_dir(*sd); !why.empty()) fail(where + ".served_dir: " + why);
        site.served_dir = *sd;
        const fs::path served = fs::path(root_given) / *sd;
        std::error_code ec;
        if (fs::symlink_status(served, ec).type() == fs::file_type::not_found) {
            site.root = served.string();
        } else {
            site.root = resolve_root(base_dir, served.string(), where + ".served_dir", cfg.folder_to_come);
            if (!site.root.starts_with(root_given == "/" ? root_given : root_given + "/"))
                fail(where + ".served_dir '" + *sd + "' leaves the project directory " + root_given + " (it resolves to " + site.root + ")");
        }
    } else if (t.contains("served_dir")) {
        fail(where + ".served_dir must be a string");
    }
    // The Laravel application's .env (2026-11-04, the Laravel answer): what site_env reads and
    // site_env_set writes, so a secret never passes through an agent. Outside the served directory.
    if (auto ef = t["env_file"].value<std::string>()) {
        if (!schedule_app(site.app)) fail(where + ".env_file names a Laravel application's .env: it goes with app = \"laravel\" or app = \"php\"");
        if (const std::string why = check_env_file(*ef); !why.empty()) fail(where + ".env_file: " + why);
        site.env_file = *ef;
    } else if (t.contains("env_file")) {
        fail(where + ".env_file must be a string");
    } else if (site.app == "laravel") {
        site.env_file = ".env";
    }
    if (!site.env_file.empty()) {
        const std::string target = (fs::path(root_given) / site.env_file).lexically_normal().string();
        if (site.root == root_given || target.starts_with(site.root + "/"))
            fail(where + ".env_file '" + site.env_file + "' lies in the directory the site serves (" + site.root + "): the application's secrets must be outside it" +
                 (site.app == "php" ? std::string(" (give the site a served_dir, the directory of the project that is served)") : std::string()));
    }

    if (t.contains("index")) site.index = index_list(t["index"], where);
    if (t.contains("try_files")) site.try_files = try_files_of(t["try_files"], where);
    if (auto pt = t["php"].as_table()) {
        check_keys(*pt, {"php = {}"}, {}, where + ".php");
        parse_fcgi_table(*pt, base_dir, site.php, where + ".php");
    }
    else if (t.contains("php")) fail(where + ": 'php' must be a table");
    // Proxy defaults for the site's locations: keep-alive to the origin, and pool bounds
    // sized for a front-end (per worker: 256 in flight, 1024 waiting, 64 idle kept), not
    // for php-fpm children.
    site.proxy.options.keep_conn = true;
    site.proxy.options.max_connections = 256;
    site.proxy.options.queue_depth = 1024;
    site.proxy.options.max_idle = 64;
    // Laravel Rust and Laravel Go stream server-sent events (EventStream): their answers pass as written
    // unless the site says otherwise; one that arrives whole still goes out in one write (alpha.147; the
    // owner's decision of 2026-12-03, docs/design-site-operations.md 28.8).
    if (binary_app(site.app)) site.proxy.options.buffering = false;
    if (auto pt = t["proxy"].as_table()) {
        parse_fcgi_table(*pt, base_dir, site.proxy, where + ".proxy");
        parse_proxy_policy(*pt, base_dir, site.proxy, where + ".proxy");
    } else if (t.contains("proxy")) {
        fail(where + ": 'proxy' must be a table");
    }
    parse_upstreams(t["upstream"], site.proxy, true, where + ".upstream");  // the preset's origin
    site.user = account_name(t["user"], where + ".user");
    site.group = account_name(t["group"], where + ".group");
    if (!site.group.empty() && site.user.empty()) fail(where + ": 'group' needs 'user'");
    // A site that only redirects serves no file and runs no code (no root; the dispatcher answers it
    // before routing): nothing to isolate.
    if (cfg.strict_users && site.user.empty() && !site.redirects_all) fail(where + ": 'user' is required (server.strict_users)");
    parse_pool(t["php"].as_table(), base_dir, cfg, site, root_given, where, runs_php(t, site));

    if (auto mode = t["tls"].value<std::string>()) {
        if (*mode != "auto") fail(where + ".tls: \"auto\" or a table { cert, key }");
        if (!cfg.acme.enabled) fail(where + ".tls = \"auto\" needs [server] acme = { email = \"...\" }");
        for (const auto& n : site.server_names)
            if (n == "*" || n.find('*') != std::string::npos)
                fail(where + ".tls = \"auto\": a certificate needs real host names in server_name (wildcards "
                     "need DNS-01, which is not supported yet)");
        TlsConfig tc;
        tc.automatic = true;
        const fs::path dir = fs::path(cfg.acme.storage) / site.server_names.front();
        tc.cert = dir / "fullchain.pem";
        tc.key = dir / "key.pem";
        site.tls = std::move(tc);
    } else if (auto tls = t["tls"].as_table()) {
        check_keys(*tls, {"tls = {}"}, {}, where + ".tls");
        auto cert = (*tls)["cert"].value<std::string>();
        auto key = (*tls)["key"].value<std::string>();
        if (!cert || !key) fail(where + ".tls: 'cert' and 'key' are required");
        TlsConfig tc;
        tc.cert = resolve(base_dir, *cert);
        tc.key = resolve(base_dir, *key);
        // A file the loader may not look at (a reload after the privilege drop) is the certificate
        // step's to explain, with the account's fix (Server::load_certificates).
        std::error_code ec;
        if (!fs::is_regular_file(tc.cert, ec) && ec != std::errc::permission_denied) fail(where + ".tls: cert file not found: " + tc.cert.string());
        if (!fs::is_regular_file(tc.key, ec) && ec != std::errc::permission_denied) fail(where + ".tls: key file not found: " + tc.key.string());
        site.tls = std::move(tc);
    }
    // The listeners' protocols: the server's unless this site names its own (a TLS port
    // kept at HTTP/1.1 next to one offering h2); sites on one address must agree, checked
    // once every site is in.
    site.protocols = cfg.protocols;
    site.h2 = cfg.h2;
    site.h2c = cfg.h2c;
    site.h3 = cfg.h3;
    site.hq_interop = cfg.hq_interop;
    site.alpn_wire = cfg.alpn_wire;
    if (t.contains("protocols")) {
        site.protocols = string_list(t["protocols"], (where + ".protocols").c_str());
        resolve_protocols(site.protocols, site.h2, site.h2c, site.h3, site.hq_interop, site.alpn_wire, where + ".protocols");
        if (site.h3 && !t.contains("tls")) fail(where + ".protocols: \"h3\" needs a TLS site (QUIC is TLS 1.3)");
    }
    site.is_default = t["default"].value_or(false);
    site.hidden_files = t["hidden_files"].value_or(false);
    site.symlinks_deny = symlinks_deny_of(t["symlinks"], false, where);
    if (auto es = t["encoded_slashes"].value<std::string>()) {
        const std::string v = to_lower(*es);
        if (v != "deny" && v != "allow") fail(where + ".encoded_slashes must be \"deny\" (a %2F or %5C in the path is 404 on this site's files, Apache's AllowEncodedSlashes Off) or \"allow\" (decoded and looked up, for an application that encodes a slash inside a path segment)");
        site.encoded_slashes_allow = v == "allow";
    } else if (t.contains("encoded_slashes")) {
        fail(where + ".encoded_slashes must be a string: \"deny\" or \"allow\"");
    }
    // A site's own trusted_proxies (2026-10-13, docs/redirects.md 2.4): which of the server's trusted
    // proxies speak for this site. It only narrows: a site that could add ranges would make the
    // server believe forged addresses for it, and those reach the jails, whose bans hold host-wide.
    if (t.contains("trusted_proxies")) {
        if (!t["trusted_proxies"].is_array()) fail(where + ".trusted_proxies must be a list of addresses, ranges or @sets ([] believes no proxy)");
        site.own_trusted_proxies = true;
        for (const auto& text : string_list(t["trusted_proxies"], (where + ".trusted_proxies").c_str())) {
            if (const std::string why = site_trusted_entry(text, cfg, site.trusted_proxies); !why.empty()) fail(where + ".trusted_proxies: " + why);
            site.trusted_proxies_text.push_back(text);
        }
    }
    if (t.contains("hsts")) parse_hsts(t["hsts"], site, where);
    // A static site has no application to leave HSTS to (the alpha.104 report): "application" would
    // silence health's suggestion while nothing sends any; a hand-written site without app may proxy.
    if (site.hsts == SiteConfig::Hsts::application && site.app == "static")
        fail(where + ".hsts = \"application\" leaves HSTS to the site's application, and an app = \"static\" site has no application: nothing would send "
                     "it; hsts = \"none\" is the decided no here, or a lifetime (hsts = \"1y\")");
    // No listen of its own: the server's addresses (1c), the TLS ones for a site with tls.
    if (site.listen.empty()) {
        site.listen = site.tls ? cfg.listen_tls : cfg.listen_plain;
        site.listen_default = true;
    }
    parse_http(t, site, where, cfg);
    // canonical (docs/redirects.md 3): one of the site's own exact names; it never points elsewhere.
    if (auto c = t["canonical"].value<std::string>()) {
        const std::string name = to_lower(*c);
        if (name.find('*') != std::string::npos) fail(where + ".canonical must be an exact name of the site, never a wildcard or \"*\"");
        if (std::find(site.server_names.begin(), site.server_names.end(), name) == site.server_names.end())
            fail(where + ".canonical = \"" + name + "\" is not one of the site's server_name entries; it names the site's own name the others redirect to");
        site.canonical = name;
        for (const auto& n : site.server_names) site.canonical_redirect = site.canonical_redirect || (n != name && n.find('*') == std::string::npos);
    } else if (t.contains("canonical")) {
        fail(where + ".canonical must be a string: the one of the site's names the others redirect to");
    }
    site.before_routing = site.http_redirect || site.canonical_redirect;
    if (auto a = t["access_log"].value<std::string>())
        site.access_log = (*a == "off" || a->empty()) ? std::string() : resolve(base_dir, *a).string();
    else site.access_log = cfg.log.access;
    // What the site keeps out of its logs and for how long (0.1.0-alpha.128, docs/configuration.md 8b):
    // the paths' overlap with what the fail2ban jails count is judged once the rules are final
    // (check_log_exclusions, after finalize_site).
    if (t.contains("access_log_exclude_paths")) {
        if (!t["access_log_exclude_paths"].is_array())
            fail(where + ".access_log_exclude_paths must be a list of URL paths ([\"/api/notices/\"]): requests under them write no access-log line");
        for (const auto& p : string_list(t["access_log_exclude_paths"], (where + ".access_log_exclude_paths").c_str())) {
            if (const std::string why = check_log_exclude_path(p); !why.empty()) fail(where + ".access_log_exclude_paths: " + why);
            if (std::find(site.access_log_exclude.begin(), site.access_log_exclude.end(), p) == site.access_log_exclude.end()) site.access_log_exclude.push_back(p);
        }
        if (site.access_log_exclude.size() > log_exclude::kMaxPaths) fail(where + ".access_log_exclude_paths: at most 16 paths");
    }
    if (t.contains("access_log_keep_days")) {
        const auto d = t["access_log_keep_days"].value<std::int64_t>();
        if (!t["access_log_keep_days"].is_integer() || !d || *d < 1 || *d > 14)
            fail(where + ".access_log_keep_days must be a whole number of days from 1 to 14: rotated lines older than that are deleted (the shipped logrotate keeps 14)");
        if (site.access_log.empty()) fail(where + ".access_log_keep_days: the site writes no access log (access_log = \"off\")");
        if (site.access_log == cfg.log.access)
            fail(where + ".access_log_keep_days needs the site's own access_log: [log] access holds other sites' lines too");
        const std::string sites_dir = (fs::path(log_directory(cfg)) / "sites").string();
        const std::string& f = site.access_log;
        if (!(f.size() > sites_dir.size() + 1 && f.compare(0, sites_dir.size(), sites_dir) == 0 && f[sites_dir.size()] == '/') || !f.ends_with(".log"))
            fail(where + ".access_log_keep_days needs the site's access_log in " + sites_dir + "/, named *.log, where agensio deletes its rotated files (" + f +
                 " is not); elsewhere logrotate's own settings decide");
        site.access_log_keep_days = static_cast<int>(*d);
    }

    if (auto arr = t["location"].as_array()) {
        std::size_t idx = 0;
        for (auto& node : *arr) {
            auto* lt = node.as_table();
            if (!lt) fail(where + ": each [[site.location]] must be a table");
            parse_location(*lt, base_dir, site, where + " [[location]] #" + std::to_string(idx + 1));
            ++idx;
        }
    } else if (t.contains("location")) {
        fail(where + ": 'location' must be an array of tables ([[site.location]])");
    }
    if (t.contains("access")) parse_access(t["access"], cfg, site, where);
    if (t.contains("refuse")) parse_refuse(t["refuse"], site, where);
    if (t.contains("auth")) parse_auth(t["auth"], cfg, site, base_dir, where);
    if (t.contains("response_headers")) parse_response_headers(t["response_headers"], site, where, &cfg.path_patterns);
    if (t.contains("response_headers_offer_declined")) {
        const toml::array* list = t["response_headers_offer_declined"].as_array();
        if (!list) fail(where + ".response_headers_offer_declined must be a list of field names: [\"X-Frame-Options\"] (the offered fields the site must not send)");
        for (const auto& e : *list) {
            const auto v = e.value<std::string>();
            const std::string name = v ? offered_response_field(*v) : std::string();
            if (name.empty())
                fail(where + ".response_headers_offer_declined: '" + (v ? *v : std::string("?")) + "' is not one of the fields offered (" +
                     std::string(kOfferedResponseFields) + "); HSTS is declined with hsts = \"application\" or \"none\"");
            auto& d = site.response_headers_offer_declined;
            if (std::find(d.begin(), d.end(), name) == d.end()) d.push_back(name);
        }
    }
    parse_response_compression(t, site, cfg.compression, where);
    if (t.contains("response_headers_baseline")) {
        const auto on = t["response_headers_baseline"].value<bool>();
        if (!on) fail(where + ".response_headers_baseline must be true or false (the preset's security baseline, docs/headers.md 4)");
        site.response_headers_baseline = *on;
    }
    // Root additions for this site: parsed as hand-written locations after the file's own, so
    // they win over the preset's at their path; the origin names the file for --explain and site_show. The same path twice (the managed
    // file's rules and the additions) is the duplicate the check in parse_location refuses.
    if (root_adds)
        for (RootAdditions& a : *root_adds) {
            if (a.site != to_lower(site.server_names.front())) continue;
            a.used = true;
            if (auto arr = a.table["location"].as_array()) {
                std::size_t idx = 0;
                for (auto& node : *arr) {
                    auto* lt = node.as_table();
                    const std::size_t before = site.locations.size();
                    try {
                        if (!lt) fail(a.label + ": each [[location]] must be a table");
                        parse_location(*lt, a.file.parent_path(), site, a.label + " [[location]] #" + std::to_string(idx + 1));
                    } catch (...) {
                        a.failed = true;
                        throw;
                    }
                    for (std::size_t i = before; i < site.locations.size(); ++i) site.locations[i].origin = "root:" + a.label;
                    ++idx;
                }
            }
            site.root_additions.push_back(a.file.string());
            if (!a.owners && site.server_file.empty()) site.server_file = a.file.string();
        }
    try {
        apply_preset(site, where);
        // Without a PHP preset nothing refused a .php the site's locations do not run: it was a file of "/", sent
        // as its source (the owner's decision, 2026-12-22). A site without PHP is a site of files.
        if (!php_preset(site.app) && site_runs_php(site)) deny_other_php(site, kAgensioOrigin);
        finalize_site(site);
        check_covered_locations(site, where);
        check_php_handlers(site, where);
    } catch (const LocationError& e) {  // a location of a root additions file: that file is root's to correct
        if (root_adds)
            for (RootAdditions& a : *root_adds) a.failed = a.failed || e.origin == "root:" + a.label;
        throw;
    }
    if (const std::string why = check_log_exclusions(site); !why.empty()) fail(where + ".access_log_exclude_paths: " + why);
    // response_compression: the codings this site offers in its order (the chooser takes the first of
    // equals), built once here so routing pays one call and no lookup, and the copies of its cached
    // files are made for these alone.
    if (site.compression.enabled) site.codings = codings_of(site.compression.codings);
    if (auto types = merged_mime_types(cfg.mime_types, site.mime_types)) {  // every location serves files with them
        for (auto& loc : site.locations) loc.mime_types = types;
        site.validation.mime_types = types;
    }
    check_refuse_conflicts(site, where);
    check_redirects(site, where);
    check_rewrites(site, cfg, where);
    check_header_endings(site, where);
    add_given_rules(site, where);
    build_response_headers(site, where);
    note_cache_over_fallback(site);
    cfg.sites.push_back(std::move(site));
}

// `owners`: the file is the main file or its owner's word (Included::owners).
void parse_sites_from(const toml::table& tbl, const fs::path& base_dir, Config& cfg, const std::string& file_label, std::vector<RootAdditions>* root_adds,
                      const std::string& source, bool owners) {
    const std::size_t first = cfg.sites.size();
    struct Stamp {  // every site this file adds carries the file's name, however it leaves
        Config& cfg;
        std::size_t first;
        const std::string& source;
        bool owners;
        ~Stamp() {
            const auto d = cfg.file_digests.find(source);
            for (std::size_t i = first; i < cfg.sites.size(); ++i) {
                cfg.sites[i].source = source;
                if (!owners) cfg.sites[i].server_file = source;
                cfg.sites[i].source_digest = d == cfg.file_digests.end() ? 0 : d->second;
                cfg.sites[i].managed = cfg.managed_files.count(source) > 0;
                if (const auto copy = cfg.preset_copies.find(source); copy != cfg.preset_copies.end()) cfg.sites[i].copied_from = copy->second;
            }
        }
    } stamp{cfg, first, source, owners};
    if (auto arr = tbl["site"].as_array()) {
        std::size_t idx = 0;
        for (auto& node : *arr) {
            auto* t = node.as_table();
            if (!t) fail(file_label + ": each [[site]] must be a table");
            parse_site(*t, base_dir, cfg, file_label + " [[site]] #" + std::to_string(idx + 1), root_adds);
            // Where this file may put a site's log (docs/configuration.md 8c).
            if (const std::string why = site_log_problem(cfg.sites.back().access_log, cfg, owners); !why.empty())
                fail(file_label + " [[site]] #" + std::to_string(idx + 1) + ".access_log: " + why);
            ++idx;
        }
    } else if (tbl.contains("site")) {
        fail(file_label + ": 'site' must be an array of tables ([[site]])");
    }
}

// Very small glob: only '*' inside the file name part is supported.
// `more`: a file that is not in its folder yet, listed as if it were.
std::vector<fs::path> expand_include(const fs::path& base_dir, const std::string& pattern, const fs::path& more) {
    fs::path p = resolve(base_dir, pattern);
    std::vector<fs::path> out;
    std::string name = p.filename().string();
    if (name.find('*') == std::string::npos) {
        out.push_back(p);
        return out;
    }
    fs::path dir = p.parent_path();
    std::error_code ec;
    // No folder is no error, one that cannot be read is: a reload would go on without its sites.
    const auto unreadable = [&] { fail("include " + pattern + ": cannot read " + dir.string() + ": " + ec.message()); };
    const fs::file_type kind = fs::status(dir, ec).type();
    if (kind == fs::file_type::none) unreadable();
    const auto star = name.find('*');
    const std::string prefix = name.substr(0, star), suffix = name.substr(star + 1);
    const auto matches = [&](const std::string& fn) { return fn.size() >= prefix.size() + suffix.size() && fn.starts_with(prefix) && fn.ends_with(suffix); };
    if (std::error_code none; !more.empty() && more.parent_path().lexically_normal() == dir.lexically_normal() && matches(more.filename().string()) &&
                              !fs::exists(fs::symlink_status(more, none)))
        out.push_back(dir / more.filename());
    if (kind != fs::file_type::directory) return out;
    ec.clear();
    // Without a throw: one entry that cannot be looked at (a link to itself, one into a closed folder) stopped every start and
    // reload. It goes on to its reader, which names it.
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        const fs::directory_entry& entry = *it;
        std::error_code why;
        if (const fs::file_type type = entry.status(why).type(); type != fs::file_type::regular && type != fs::file_type::none) continue;
        if (matches(entry.path().filename().string())) out.push_back(entry.path());
    }
    if (ec) unreadable();
    std::sort(out.begin(), out.end());
    return out;
}

}  // namespace

namespace {
std::string size_words_short(std::uint64_t bytes) {
    char buf[32];
    if (bytes >= (1ull << 30)) std::snprintf(buf, sizeof buf, "%.1f GB", static_cast<double>(bytes) / (1ull << 30));
    else if (bytes >= (1ull << 20)) std::snprintf(buf, sizeof buf, "%.1f MB", static_cast<double>(bytes) / (1ull << 20));
    else if (bytes >= 1024) std::snprintf(buf, sizeof buf, "%.1f KB", static_cast<double>(bytes) / 1024);
    else std::snprintf(buf, sizeof buf, "%llu bytes", static_cast<unsigned long long>(bytes));
    std::string s = buf;
    if (const std::size_t dot = s.find(".0 "); dot != std::string::npos) s.erase(dot, 2);  // "1.0 MB" -> "1 MB"
    return s;
}
}  // namespace

std::string body_refused_text(const SiteConfig* site, std::string_view remote, std::uint64_t declared, std::size_t limit, bool at_least) {
    const std::string sizes = "a request body of " + std::string(at_least ? "at least " : "") + size_words_short(declared) + " from " + std::string(remote) +
                              " refused with 413: ";
    if (!site) return sizes + "above the server's max_body_size of " + size_words_short(limit);
    const std::string name = site->server_names.empty() ? std::string("?") : site->server_names.front();
    return "site " + name + ": " + sizes + "its max_body_size is " + size_words_short(limit) + (site->max_body_size ? "" : " (the server's default)") +
           "; site_update with settings {max_body_size} raises it, up to [control] site_limits";
}

bool proxy_app(std::string_view app) noexcept { return app == "proxy" || rails_app(app) || python_app(app) || node_app(app) || binary_app(app); }
bool schedule_app(std::string_view app) noexcept { return app == "laravel" || app == "php"; }
std::string schedule_unit_name(std::string_view site, bool timer) { return "agensio-schedule-" + std::string(site) + (timer ? ".timer" : ".service"); }
bool site_scheduler(const SiteConfig& site) noexcept { return schedule_app(site.app) || (binary_app(site.app) && site.scheduler); }

std::vector<std::string> app_unit_names(const SiteConfig& site) {
    if (!service_app(site.app) || site.user.empty()) return {};
    std::vector<std::string> out{"agensio-app-" + site.user + ".service"};
    if (binary_app(site.app) && site.queue_worker) out.push_back("agensio-queue-" + site.user + ".service");
    return out;
}
bool rails_app(std::string_view app) noexcept { return app == "rails" || app == "redmine"; }
bool python_app(std::string_view app) noexcept { return app == "django" || app == "wagtail"; }
bool service_app(std::string_view app) noexcept { return rails_app(app) || python_app(app) || node_app(app) || binary_app(app); }
bool node_app(std::string_view app) noexcept { return app == "node"; }
bool binary_app(std::string_view app) noexcept { return app == "laravel-rust" || app == "laravel-go"; }
std::size_t preset_max_body_size(std::string_view app) noexcept { return binary_app(app) ? 16u * 1024 * 1024 : 0; }

std::string check_entry(std::string_view e, std::string_view app) {
    const bool binary = binary_app(app);
    // No segment . or ..: the path stays in the project. A Node entry may lie in a directory whose name
    // begins with a dot (Next.js builds .next/standalone/server.js; refused until 0.1.0-alpha.163); a
    // binary's never does, so an ELF file in one (node_modules/.bin's) is never a site's binary.
    // A first segment . or .. is a path that is not relative to the project; a binary's first segment
    // beginning with a dot is the dot rule's, as further on (the alpha.163 report's F7: ".bin/app").
    auto bad_segment = [&](std::string_view seg) { return seg == "." || seg == ".." || (binary && seg.starts_with('.')); };
    if (e.empty() || e.size() > 255) return "entry is 1 to 255 characters";
    const std::string_view first = e.substr(0, e.find('/'));
    if (e.front() == '/' || e.front() == '-' || first == "." || first == "..")
        return "entry '" + std::string(e) + "' must be a path relative to the project directory (" + (binary ? "app" : "server/server.js") + ")";
    if (e.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/") != std::string_view::npos)
        return "entry '" + std::string(e) + "' holds a character that is not a letter, digit, '.', '_', '-' or '/'";
    bool plain = e.find("//") == std::string_view::npos && e.back() != '/' && !bad_segment(first);
    for (std::size_t p = e.find('/'); plain && p != std::string_view::npos; p = e.find('/', p + 1))
        plain = !bad_segment(e.substr(p + 1, e.find('/', p + 1) - p - 1));
    if (!plain)
        return "entry '" + std::string(e) + "' must be a plain path: no '//', no segment " + (binary ? "starting with '.'" : "'.' or '..'");
    if (!binary && !e.ends_with(".js") && !e.ends_with(".mjs") && !e.ends_with(".cjs")) return "entry '" + std::string(e) + "' must be a .js, .mjs or .cjs file";
    return "";
}

std::string check_site_name(std::string_view name) {
    if (name == "*" || valid_host_name(name.starts_with("*.") ? name.substr(2) : name)) return {};
    asio::error_code ec;
    (void)asio::ip::make_address(std::string(name), ec);
    if (!ec && name.find('%') == std::string_view::npos) return {};
    return "\"" + std::string(name) + "\" is no name a visitor asks for: write a host name (letters, digits, '-' and '_' in parts joined by dots, an "
           "international name in its xn-- form; no port, no final dot), an IP address (192.0.2.1, 2001:db8::1 without brackets), \"*.example.com\" or \"*\"";
}

std::string check_peer_name(std::string_view name) {
    const std::string text(name);
    const std::string quoted = "\"" + text + "\"";
    // An address: what the stack reads as one, without a zone ("fe80::1%eth0" is no certificate's address).
    if (name.find('%') == std::string_view::npos) {
        asio::error_code ec;
        (void)asio::ip::make_address(text, ec);
        if (!ec) return {};
    }
    if (name.find('*') != std::string_view::npos)
        return quoted + " is a pattern: server_name is the one name asked of the origin and looked for in its certificate (which may "
                        "itself be a wildcard); write a name the pattern covers";
    if (name.size() > 1 && name.back() == '.' && check_peer_name(name.substr(0, name.size() - 1)).empty())
        return quoted + " ends with a final dot: no certificate names a host that way, so it would never verify; write \"" +
               text.substr(0, text.size() - 1) + "\"";
    if (valid_host_name(name)) return {};
    // A value that ends in a number is refused for that reason, said: the characters are a name's,
    // so the general message seemed met (the test VPS's report on 0.1.0-alpha.146, note a).
    const std::string_view last = name.substr(name.rfind('.') == std::string_view::npos ? 0 : name.rfind('.') + 1);
    const auto all_digits = [](std::string_view v) { return !v.empty() && v.find_first_not_of("0123456789") == std::string_view::npos; };
    if (all_digits(last)) {
        if (name.find_first_not_of("0123456789.") == std::string_view::npos)
            return quoted + " is not an IP address (an IPv4 address is four numbers from 0 to 255, 192.0.2.1, without leading zeros) "
                            "and not a host name either, since a host name's last label is never a number";
        return quoted + " ends in a number, which no host name does (its last label is never all digits), and it is not an IP address";
    }
    return quoted + " is neither a host name (labels of letters, digits, '-' and '_' joined by dots, an international name in its "
                    "xn-- form, no final dot, 253 characters at most) nor an IP address (192.0.2.1, 2001:db8::1: no brackets, no port)";
}

std::string check_served_dir(std::string_view p) {
    const std::string q(p);
    if (p.empty() || p.size() > 255) return "served_dir is 1 to 255 characters";
    if (p.front() == '/' || p.front() == '.' || p.front() == '-')
        return "served_dir '" + q + "' must be a directory relative to the project directory (public, web/public)";
    if (p.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/") != std::string_view::npos)
        return "served_dir '" + q + "' holds a character that is not a letter, digit, '.', '_', '-' or '/'";
    if (p.find("//") != std::string_view::npos || p.find("/.") != std::string_view::npos || p.back() == '/')
        return "served_dir '" + q + "' must be a plain path: no '//', no segment starting with '.', no '/' at the end";
    return "";
}

std::string check_env_file(std::string_view p) {
    const std::string q(p);
    if (p.empty() || p.size() > 255) return "env_file is 1 to 255 characters";
    if (p.front() == '/' || p.back() == '/') return "env_file '" + q + "' must be a file relative to the project directory (.env, shared/.env)";
    if (p.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/") != std::string_view::npos)
        return "env_file '" + q + "' holds a character that is not a letter, digit, '.', '_', '-' or '/'";
    std::size_t at = 0;
    while (at <= p.size()) {
        const std::size_t end = std::min(p.find('/', at), p.size());
        const std::string_view seg = p.substr(at, end - at);
        const bool last = end == p.size();
        if (seg.empty() || seg == "." || seg == ".." || (!last && seg.front() == '.') || seg.front() == '-')
            return "env_file '" + q + "' must be a plain path: no empty, '.' or '..' segment, no directory starting with '.' or '-'";
        at = end + 1;
    }
    return "";
}

std::string check_project_name(std::string_view n) {
    if (n.empty() || n.size() > 64) return "project is 1 to 64 characters";
    for (std::size_t i = 0; i < n.size(); ++i) {
        const char c = n[i];
        if (!((c >= 'a' && c <= 'z') || c == '_' || (i > 0 && c >= '0' && c <= '9')))
            return "project '" + std::string(n) + "' is not a Python package name: lower-case letters, digits and '_', not starting with a digit";
    }
    // What `django-admin startproject` refuses (a name that shadows an importable module), the
    // ones a project meets first, and agensio's own settings module.
    static constexpr std::string_view taken[] = {"django", "wagtail", "gunicorn", "site", "test", "tests", "os", "sys", "io", "json", "email",
                                                 "http", "logging", "types", "string", "code", "random", "secrets", "select", "signal",
                                                 "socket", "time", "abc", "array", "agensio_settings", "pip", "setuptools", "venv"};
    for (std::string_view t : taken)
        if (n == t) return "project '" + std::string(n) + "' is the name of a module the project would shadow; choose another (mysite, blog, cms)";
    return "";
}

AppContext app_context(const Config& cfg, const SiteConfig& site) {
    AppContext a;
    const std::string first = site.server_names.empty() ? std::string() : site.server_names.front();
    bool tls = site.tls.has_value();
    for (const auto& s : cfg.sites) {
        if (s.server_names.empty() || s.server_names.front() != first) continue;
        if (s.tls) tls = true;
        if (s.http_redirect) a.https_redirect = true;
        if (s.hsts == SiteConfig::Hsts::on) a.hsts = true;
    }
    const std::string scheme = tls ? "https://" : "http://";
    for (const auto& n : site.server_names) {
        if (n == "*") continue;
        const bool wild = n.starts_with("*.");
        const std::string host = wild ? n.substr(1) : n;  // Django's ".example.com" matches the domain and its subdomains
        if (host.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-") != std::string::npos) continue;
        a.hosts += (a.hosts.empty() ? "" : ",") + host;
        a.origins += (a.origins.empty() ? "" : ",") + scheme + (wild ? "*" + host : host);
        if (a.base_url.empty() && !wild) a.base_url = scheme + host;
    }
    if (!site.canonical.empty()) a.base_url = scheme + site.canonical;  // the only name the application sees (docs/redirects.md 3.4)
    return a;
}

bool php_app(std::string_view app) { return php_preset(std::string(app)) != nullptr; }
const std::vector<std::string>& php_suffixes() { return kPhpSuffixes; }
bool source_ending(std::string_view path) { return has_ending(path, kPhpSuffixes) || has_ending(path, kSourceBackups); }
const std::vector<const char*>& preset_refused_paths(std::string_view app) {
    static const std::vector<const char*> none;
    return rails_app(app) ? kRailsRefused : python_app(app) ? kDjangoRefused : node_app(app) ? kNodeRefused : binary_app(app) ? kBinaryRefused : none;
}

bool copyable_preset(std::string_view app) { return php_app(app) && app != "php"; }

const std::string& application(const SiteConfig& site) noexcept { return site.copied_from.empty() ? site.app : site.copied_from; }

std::string copied_preset(std::string_view text) {
    text = text.substr(0, text.find('\n'));
    json::Value spec;
    std::string error;
    if (text.find("\"copied_from\"") == std::string_view::npos || !json::parse(text.substr(text.find('{')), spec, error)) return "";
    const std::string preset(spec["copied_from"].get("preset"));
    return spec.get("app") == "php" && copyable_preset(preset) ? preset : std::string();
}

const RefusePattern* refuses_ending(const RefuseSet& set, const std::string& dir, const std::string& ending) {
    const RefusePattern* p = nullptr;
    for (const char* file : {"0", "z", "0/z"})  // two names no pattern of one name takes both of, and one a directory further down
        if (!(p = refuse::match(set, dir + file + ending))) return nullptr;
    return p;
}

std::optional<PresetRules> preset_rules(const std::string& app) {
    const PhpPreset* p = php_preset(app);
    if (!p) return std::nullopt;
    PresetRules r;
    r.subdir = p->subdir;
    r.subdir_required = p->subdir_required;
    r.any_php = p->any_php;
    r.front_controller = p->front_controller;
    for (const char* dir : p->php_dirs) r.script_dirs.emplace_back(dir);
    for (const char* e : p->entries) r.entry_points.emplace_back(e);
    if (!p->any_php) r.entry_points.emplace_back("/index.php");
    for (const Shield& sh : p->shields) {
        if (sh.allow) r.only_endings.emplace_back(sh.path, *sh.allow);
        if (sh.cache) r.lifetimes.emplace_back(sh.path, sh.cache);
        r.directories.emplace_back(sh.path, sh.fallback);
    }
    return r;
}

// What a preset refuses wherever the site's locations lie, as `refuse` patterns (docs/design-refusals.md
// 8): its endings, the endings below one directory, the directories and the files never answered. A
// path a pattern before it refuses already is left out (Drupal's /composer.json by composer.json). Any
// other app has none. What the site itself runs below a shield is apply_preset's to add.
std::vector<std::string> preset_patterns(const std::string& app) {
    std::vector<std::string> out;
    RefuseSet kept;
    auto add = [&](const std::string& text) {
        RefusePattern p;
        if (const std::string why = refuse::compile(text, p); !why.empty()) fail("the " + app + " preset: " + why);  // a table's mistake: the unit tests load every preset
        const bool covered = text.find('*') == std::string::npos &&
                             std::any_of(kept.patterns.begin(), kept.patterns.end(), [&](const RefusePattern& k) { return refuse::matches(k, text); });
        if (covered) return;
        out.push_back(text);
        kept.patterns.push_back(std::move(p));
    };
    auto endings = [&](const std::vector<std::string>& list, const std::string& dir = {}) {
        for (const std::string& e : list) add(ending_pattern(e, dir));
    };
    if (const PhpPreset* p = php_preset(app)) {
        for (const std::string& e : kPhpSuffixes)
            if (e != ".php") add(ending_pattern(e));  // .php itself is the suffix locations': it runs, or it is their 404
        endings(p->refuse);
        for (const Shield& sh : p->shields)
            if (sh.extra) endings(*sh.extra, sh.path);
        for (const char* dir : p->never_dirs) add(dir);
        for (const char* file : p->never) add(file);
        if (p->any_php && p->php_dirs.empty())  // any .php runs, so none below a shield; elsewhere the .php location's 404 is enough
            for (const Shield& sh : p->shields) add(ending_pattern(".php", sh.path));
        return out;
    }
    if (rails_app(app)) endings(kRailsRefusedEndings);
    if (python_app(app)) endings(kDjangoRefusedEndings);
    if (node_app(app) || binary_app(app)) endings(kNodeRefusedEndings);
    for (const char* path : preset_refused_paths(app)) add(path);
    // Wagtail serves documents through its own view (/documents/ID/NAME), which checks a collection's
    // privacy; the files themselves are never answered from disk.
    if (app == "wagtail") add("/media/documents/");
    return out;
}

std::string runtime_dir(const ControlConfig& control, std::string_view runtime) {
    if (runtime == "ruby") return control.runtimes.ruby;
    if (runtime == "node") return control.runtimes.node;
    if (runtime == "php") return control.runtimes.php;
    if (runtime == "python3") return control.runtimes.python3;
    return "";
}

std::vector<TryStep> parse_try_files(const std::vector<std::string>& items) {
    std::vector<TryStep> out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        const std::string& item = items[i];
        const bool last = i + 1 == items.size();
        TryStep step;
        if (item == "$uri") {
            step.kind = TryStep::Kind::uri;
        } else if (item == "$uri/") {
            step.kind = TryStep::Kind::uri_dir;
        } else if (!item.empty() && item[0] == '=') {
            if (!last) throw std::invalid_argument("'" + item + "' must be the last element");
            if (item != "=403" && item != "=404")
                throw std::invalid_argument("'" + item + "': only =403 and =404 are supported");
            step.kind = TryStep::Kind::status;
            step.status = item == "=403" ? 403 : 404;
        } else if (!item.empty() && item[0] == '/') {
            if (!last) throw std::invalid_argument("fallback '" + item + "' must be the last element");
            // A "?$query_string" suffix (the nginx idiom) is accepted and dropped: static
            // serving ignores the query, and FastCGI (phase C) forwards the original one.
            std::string target = item.substr(0, item.find('?'));
            if (target.find('$') != std::string::npos)
                throw std::invalid_argument("'" + item + "': variables are not supported in a fallback path");
            if (!normalize_target(target, step.target))
                throw std::invalid_argument("'" + item + "' is not a valid fallback path");
            step.kind = TryStep::Kind::fallback;
        } else {
            throw std::invalid_argument("'" + item + "': expected $uri, $uri/, =403, =404 or a /path");
        }
        out.push_back(std::move(step));
    }
    return out;
}

namespace {
std::string list_text(const std::vector<std::string>& v) {
    std::string s = "[";
    for (std::size_t i = 0; i < v.size(); ++i) s += (i ? ", " : "") + toml_text(v[i]);
    return s + "]";
}
// Names with their values (request_headers, set, env, extra), in the order the loader reads a table: by name.
std::string pairs_text(std::vector<std::pair<std::string, std::string>> v) {
    std::sort(v.begin(), v.end());
    std::string s = "{";
    for (std::size_t i = 0; i < v.size(); ++i) s += (i ? ", " : " ") + toml_text(v[i].first) + " = " + toml_text(v[i].second);
    return s + " }";
}
void print_list(std::ostream& out, const char* key, const std::vector<std::string>& v) { out << key << " = " << list_text(v) << "\n"; }
void print_try_files(std::ostream& out, const std::vector<TryStep>& v) {
    if (v.empty()) return;
    out << "try_files = [";
    for (std::size_t i = 0; i < v.size(); ++i) {
        out << (i ? ", " : "") << '"';
        switch (v[i].kind) {
            case TryStep::Kind::uri: out << "$uri"; break;
            case TryStep::Kind::uri_dir: out << "$uri/"; break;
            case TryStep::Kind::status: out << "=" << v[i].status; break;
            case TryStep::Kind::fallback: out << v[i].target; break;
        }
        out << '"';
    }
    out << "]\n";
}
// `php` (the site's), `fastcgi`, `proxy` or `cgi` = { ... } as one table: every key that table takes, at the
// value in effect, and no other, so the line loads as it stands (test_explain_loads_back holds the keys to the
// reference table). A pool agensio generates is printed by its own keys: its socket follows from them, and a
// site that names the socket has an existing pool, whose file is written for nobody.
void print_upstream(std::ostream& out, std::string_view table, const UpstreamConfig& u, const SiteConfig& site) {
    const UpstreamOptions& o = u.options;
    const char* before = " = { ";
    out << table;
    const auto put = [&](const char* key, const auto& value) {
        out << before << key << " = " << value;
        before = ", ";
    };
    const auto flag = [](bool v) { return v ? "true" : "false"; };
    const auto seconds = [](std::chrono::milliseconds v) { return static_cast<double>(v.count()) / 1000.0; };
    if (table == "proxy") {
        put("host", toml_text(u.host));
        put("forwarded", toml_text(u.forwarded));
        put("redirects", u.rewrite_redirects ? "\"rewrite\"" : "\"pass\"");
        if (!u.set_headers.empty()) put("request_headers", pairs_text(u.set_headers));
        if (!u.hide.empty()) put("hide", list_text(u.hide));
        if (std::any_of(u.addresses.begin(), u.addresses.end(), [](const UpstreamAddress& a) { return a.tls; }))
            put("tls", std::string("{ verify = ") + flag(u.tls.verify) + (u.tls.server_name.empty() ? "" : ", server_name = " + toml_text(u.tls.server_name)) +
                           (u.tls.ca_file.empty() ? "" : ", ca = " + toml_text(u.tls.ca_file)) + " }");
        put("upgrade", flag(u.upgrade));
        put("tunnel_timeout", u.tunnel_timeout_s);
        put("pool", o.shared_pool ? "\"shared\"" : "\"worker\"");
    } else if (table == "cgi") {
        if (!u.interpreter.empty()) put("interpreter", toml_text(u.interpreter));
        if (!u.env.empty()) put("env", pairs_text(u.env));
    } else {
        const PhpPool& pool = site.pool;
        if (!pool.generated || u.address.key != site.php.address.key) put("socket", toml_text(u.address.key));
        if (!u.remote_root.empty()) put("remote_root", toml_text(u.remote_root));
        if (pool.generated && table == "php") {
            put("children", pool.children);
            put("pm", toml_text(pool.pm));
            put("max_requests", pool.max_requests);
            put("memory_limit", toml_text(pool.memory_limit));
            put("max_execution_time", pool.max_execution_time);
            put("max_input_time", pool.max_input_time);
            if (pool.version_from == "site") put("version", toml_text(pool.version));
            put("open_basedir", list_text(pool.open_basedir));
            if (!pool.extra.empty()) put("extra", pairs_text(pool.extra));
        }
        put("keep_conn", flag(o.keep_conn));
        put("path_info", flag(o.path_info));
    }
    put("buffering", flag(o.buffering));
    put("buffer_max", o.buffer_max);
    put("buffer_file_max", o.buffer_file_max);
    put("request_buffering", flag(o.request_buffering));
    put("request_buffer_max", o.request_buffer_max);
    put("head_max", o.head_max);
    put("send_timeout", seconds(o.send_timeout));
    put("read_timeout", seconds(o.read_timeout));
    put("max_connections", o.max_connections);
    put("queue_depth", o.queue_depth);
    put("queue_wait", seconds(o.queue_wait));
    put("priority_reserve", o.priority_reserve);
    if (table != "cgi") {  // a CGI process is started for one request and kept for none
        put("connect_timeout", seconds(o.connect_timeout));
        put("max_idle", o.max_idle);
        put("idle_timeout", seconds(o.idle_timeout));
        put("max_fails", o.max_fails);
        put("fail_timeout", seconds(o.fail_timeout));
    }
    out << " }\n";
}
}  // namespace

std::string mime_types_toml(const MimeTypes& t) {
    std::string out = "{";
    bool first = true;
    for (const auto* table : {&t.endings, &t.paths})
        for (const auto& [key, m] : *table) {  // keys and types hold no '"' or '\\' (mime_entry_problem)
            out += (first ? " \"" : ", \"") + key + "\" = ";
            out += m.encoding.empty() ? "\"" + m.type + "\"" : "{ type = \"" + m.type + "\", encoding = \"" + m.encoding + "\" }";
            first = false;
        }
    return out + (first ? "}" : " }");
}

json::Value mime_types_json(const MimeTypes& t) {
    json::Value out = json::Value::object();
    for (const auto* table : {&t.endings, &t.paths})
        for (const auto& [key, m] : *table)
            out.set(key, m.encoding.empty() ? json::Value(m.type) : json::Value::object().set("type", m.type).set("encoding", m.encoding));
    return out;
}

// A response_compression table as TOML, every field (docs/configuration.md 20); a site's adds its
// exclude_paths.
static std::string compression_toml(const CompressionConfig& c, bool site) {
    const auto b = [](bool v) { return v ? "true" : "false"; };
    std::string s = std::string("enabled = ") + b(c.enabled);
    if (site) s += ", exclude_paths = " + list_text(c.exclude_paths);
    s += std::string(", compress_signed_in = ") + b(c.compress_signed_in) + ", compress_event_streams = " + b(c.compress_event_streams) +
         ", offload = " + b(c.offload) + ", codings = " + list_text(c.codings) + ", levels = { zstd = " + std::to_string(c.level_zstd) +
         ", br = " + std::to_string(c.level_br) + ", gzip = " + std::to_string(c.level_gzip) + " }, min_size = " + std::to_string(c.min_size) +
         ", extra_types = " + list_text(c.extra_types);
    return s;
}

std::vector<std::string_view> compression_own_fields(const CompressionConfig& c) {
    static constexpr std::pair<CompressionConfig::Field, std::string_view> kNames[] = {
        {CompressionConfig::f_enabled, "enabled"},           {CompressionConfig::f_exclude_paths, "exclude_paths"},
        {CompressionConfig::f_signed_in, "compress_signed_in"}, {CompressionConfig::f_event_streams, "compress_event_streams"},
        {CompressionConfig::f_offload, "offload"},           {CompressionConfig::f_codings, "codings"},
        {CompressionConfig::f_levels, "levels"},             {CompressionConfig::f_min_size, "min_size"},
        {CompressionConfig::f_extra_types, "extra_types"},
    };
    std::vector<std::string_view> out;
    for (const auto& [f, name] : kNames)
        if (c.own & f) out.push_back(name);
    return out;
}

// Which fields of a site's response_compression the site named itself, for the comment beside it.
static std::string compression_own(const CompressionConfig& c) {
    std::string s;
    for (const std::string_view name : compression_own_fields(c)) s += (s.empty() ? "" : ", ") + std::string(name);
    return s;
}

std::vector<std::string> upstream_origins(const UpstreamConfig& u) {
    std::vector<std::string> v;
    for (const UpstreamAddress& a : u.addresses) v.push_back(a.key + u.rewrite);
    return v;
}

void explain_config(const Config& cfg, std::ostream& out) {
    out << "# effective configuration of " << cfg.config_path.string() << " (presets expanded)\n";
    if (!cfg.mime_types.empty()) out << "mime_types = " << mime_types_toml(cfg.mime_types) << "   # over the built-in table, for every site\n";
    out << "\n[server]\n";
    print_list(out, "protocols", cfg.protocols);
    out << "http2 = { max_concurrent_streams = " << cfg.http2.max_concurrent_streams << " }\n";
    out << "http3 = { retry = \"" << cfg.http3.retry << "\", alt_svc = " << (cfg.http3.alt_svc ? "true" : "false")
        << " }\n";
    // Every site's defaults: a site's own table overrides what it names (docs/configuration.md 20).
    {
        const CompressionConfig& c = cfg.compression;
        const auto b = [](bool v) { return v ? "true" : "false"; };
        out << "\n[response_compression]  # every site's defaults; a site's own response_compression overrides what it names\n"
            << "enabled = " << b(c.enabled) << "\ncompress_signed_in = " << b(c.compress_signed_in) << "\ncompress_event_streams = " << b(c.compress_event_streams)
            << "\noffload = " << b(c.offload) << "\n";
        print_list(out, "codings", c.codings);
        out << "levels = { zstd = " << c.level_zstd << ", br = " << c.level_br << ", gzip = " << c.level_gzip << " }\nmin_size = " << c.min_size << "\n";
        print_list(out, "extra_types", c.extra_types);
    }
    for (const auto& site : cfg.sites) {
        out << "\n[[site]]";
        if (!site.app.empty()) out << "  # app = \"" << site.app << "\"";
        out << "\n";
        print_list(out, "server_name", site.server_names);
        // Every other preset's expansion stands without app. A proxied one's stands on "proxy", which adds nothing
        // to what is printed and lets a site have no root.
        if (proxy_app(site.app)) out << "app = \"proxy\"\n";
        // Without app, only for the locations that use it with its path (below).
        if (proxy_app(site.app) || !site.proxy.rewrite.empty()) print_list(out, "upstream", upstream_origins(site.proxy));
        if (site.listen_default) {
            out << "listen = " << list_text(site.listen) << "   # the server's " << (site.tls ? "listen_tls" : "listen_plain") << ", the site names none\n";
        } else {
            print_list(out, "listen", site.listen);
        }
        if (site.protocols != cfg.protocols) print_list(out, "protocols", site.protocols);
        if (site.is_default) out << "default = true\n";
        if (!site.root.empty()) out << "root = " << toml_text(site.root) << "\n";  // none on a site that only redirects
        print_list(out, "index", site.index);
        print_try_files(out, site.try_files);
        if (site.tls && site.tls->automatic)
            out << "tls = \"auto\"  # " << site.tls->cert.string() << ", " << site.tls->key.string() << "\n";
        else if (site.tls)
            out << "tls = { cert = \"" << site.tls->cert.string() << "\", key = \"" << site.tls->key.string()
                << "\" }\n";
        if (!site.http_listen.empty()) {
            out << "http = { mode = \"" << http_mode(site) << "\", listen = [";
            for (std::size_t i = 0; i < site.http_listen.size(); ++i) out << (i ? ", " : "") << "\"" << display_listen(site.http_listen[i]) << "\"";
            out << "] }" << (site.http_given ? "" : "  # the default for port 443") << "\n";
        } else {
            out << "http = \"" << http_mode(site) << "\"" << (site.http_given ? "" : "  # the default") << "\n";
        }
        if (!site.canonical.empty()) out << "canonical = \"" << site.canonical << "\"\n";
        if (site.hsts == SiteConfig::Hsts::application) out << "hsts = \"application\"\n";
        else if (site.hsts == SiteConfig::Hsts::none) out << "hsts = \"none\"\n";
        else if (site.hsts == SiteConfig::Hsts::on)
            out << "hsts = { max_age = " << site.hsts_max_age << ", subdomains = " << (site.hsts_subdomains ? "true" : "false") << " }\n";
        if (site.own_trusted_proxies) print_list(out, "trusted_proxies", site.trusted_proxies_text);
        if (site.max_body_size) out << "max_body_size = " << site.max_body_size << "\n";
        if (const bool on = site.response_headers_baseline.value_or(!site.app.empty()); on || site.response_headers_baseline)
            out << "response_headers_baseline = " << (on ? "true" : "false")
                << (on && php_preset(site.app) ? "   # in a copy without app it is a static site's: the HTML files it serves get Cache-Control: no-cache too" : "") << "\n";
        if (!site.response_headers_offer_declined.empty()) print_list(out, "response_headers_offer_declined", site.response_headers_offer_declined);
        if (!site.user.empty()) out << "user = \"" << site.user << "\"\n";
        if (!site.group.empty()) out << "group = \"" << site.group << "\"\n";
        if (site.php.configured) print_upstream(out, "php", site.php, site);
        if (site.pool.generated) {
            out << "# php-fpm pool " << site.pool.name << (site.pool.version.empty() ? std::string() : " for PHP " + site.pool.version)
                << " (generated by `agensio pools`):\n";
            std::istringstream ini(render_pool(cfg, site, cfg.group.empty() ? "<agensio group>" : cfg.group));
            for (std::string line; std::getline(ini, line);) out << "#   " << line << "\n";
        }
        out << "hidden_files = " << (site.hidden_files ? "true" : "false") << "\nsymlinks = \""
            << (site.symlinks_deny ? "deny" : "allow") << "\"\n";
        out << "access_log = \"" << (site.access_log.empty() ? "off" : site.access_log) << "\"\n";
        if (!site.access_log_exclude.empty()) print_list(out, "access_log_exclude_paths", site.access_log_exclude);
        if (site.access_log_keep_days) out << "access_log_keep_days = " << site.access_log_keep_days << "\n";
        if (!site.login_paths.empty()) print_list(out, "login_paths", site.login_paths);
        if (!site.public_archives.empty()) print_list(out, "public_archives", site.public_archives);
        if (!site.mime_types.empty()) out << "mime_types = " << mime_types_toml(site.mime_types) << "   # over [mime_types] and the built-in table\n";
        if (const CompressionConfig& c = site.compression; !c.enabled)
            out << "response_compression = false  # " << ((c.own & CompressionConfig::f_enabled) ? "this site's" : "from [response_compression]") << "\n";
        else
            out << "response_compression = { " << compression_toml(c, true) << " }  # "
                << (c.own ? "this site's: " + compression_own(c) + "; the rest from [response_compression]" : std::string("from [response_compression]"))
                << "\n";
        if (!site.refuse.empty()) {
            out << "# refused with 404 whichever location would serve them (docs/configuration.md 6b)\n";
            std::vector<std::string> own;
            for (const auto& p : site.refuse.patterns)
                if (!p.preset) own.push_back(p.text);
            if (own.size() == site.refuse.patterns.size()) {
                print_list(out, "refuse", own);
            } else {  // one list, whose is what in its comments: a copy of the site without app keeps both
                out << "refuse = [\n";
                for (const bool preset : {false, true}) {
                    if (preset || !own.empty()) out << "    # " << (preset ? "preset:" + site.app : std::string("the site's")) << "\n";
                    for (const auto& p : site.refuse.patterns)
                        if (p.preset == preset) out << "    " << toml_text(p.text) << ",\n";
                }
                out << "]\n";
            }
        }
        if (site.encoded_slashes_allow) out << "encoded_slashes = \"allow\"\n";
        for (const auto& r : site.redirects.rules) {  // docs/configuration.md 14b
            out << "\n[[site.redirect]]\nfrom = " << toml_text(r.text) << "\n";
            if (r.exact) out << "match = \"exact\"\n";
            if (r.status != 410) out << "to = " << toml_text(r.to) << "\n";
            out << "status = " << r.status << "\n";
            if (!r.exact && r.status != 410 && !r.keep_remainder) out << "remainder = \"drop\"\n";
            if (r.status != 410 && r.keep_query != r.params.empty()) out << "query = \"" << (r.keep_query ? "keep" : "drop") << "\"\n";
            if (r.status == 301 || r.status == 308) out << "cache = " << (r.cache_control.empty() ? std::string("\"none\"") : r.cache_control.substr(8)) << "   # seconds\n";
        }
        for (const auto& r : site.rewrite_specs) {  // docs/configuration.md 14d, as written and in the order written
            out << "\n[[site.rewrite]]\nfrom = " << toml_text(r.from) << "\n";
            if (r.match == rewrite::Match::exact) out << "match = \"exact\"\n";
            if (r.match == rewrite::Match::regex) out << "match = \"regex\"\n";
            if (r.when == rewrite::When::no_file) out << "when = \"no_file\"\n";
            out << "to = " << toml_text(r.to) << "\n";
            if (r.remainder == rewrite::Part::drop) out << "remainder = \"drop\"\n";
            if (r.query == rewrite::Part::drop) out << "query = \"drop\"\n";
        }
        for (const auto& r : site.access) {
            out << "\n[[site.access]]";
            if (r.origin == "preset:wordpress") out << "   # from preset:wordpress: " << r.path << " stays open for the public front end";
            else if (!r.origin.empty()) out << "   # from " << r.origin;
            out << "\npath = " << toml_text(r.path) << "\n";
            if (r.exact) out << "match = \"exact\"\n";
            print_list(out, "allow", r.allow_text);
            if (r.report) out << "mode = \"report\"\n";
        }
        const auto& hr = site.response_headers.rules;
        if (std::any_of(hr.begin(), hr.end(), [](const HeaderRule& r) { return r.baseline; }))
            out << "\n# security baseline ("
                << (site.app.empty() ? std::string("response_headers_baseline = true, a static site's") : "app = \"" + site.app + "\"; response_headers_baseline = false turns it off")
                << "): Referrer-Policy: strict-origin-when-cross-origin where the answer has none, X-Content-Type-Options: nosniff on the files and "
                   "error pages agensio serves, X-Powered-By removed"
                << (site.app.empty() || site.app == "static" ? ", Cache-Control: no-cache on the HTML files it serves" : "")
                << ", Content-Security-Policy: script-src 'none' on the .svg and .svgz files it serves"
                << "; a [[site.response_headers]] rule naming one of them decides instead\n";
        for (const auto& r : site.response_headers.rules) {
            if (r.baseline) continue;
            out << "\n[[site.response_headers]]";
            if (r.preset) out << "   # preset:" << site.app << " (a field a rule of the site's own names at this path decides instead)";
            out << "\npath = " << toml_text(r.path.size() > 1 && !r.exact && !r.regex ? r.path + "/" : r.path) << "\n";
            if (r.exact) out << "match = \"exact\"\n";
            if (r.regex) out << "match = \"regex\"\n";
            if (r.success_only) out << "when = \"success\"\n";
            if (!r.endings.empty()) print_list(out, "endings", r.endings);
            if (!r.set.empty()) out << "set = " << pairs_text(r.set) << "\n";
            if (!r.fallback.empty()) out << "default = " << pairs_text(r.fallback) << "\n";
            if (!r.remove.empty()) print_list(out, "remove", r.remove);
        }
        for (const auto& r : site.auth) {
            out << "\n[[site.auth]]";
            if (r.origin == "preset:wordpress") out << "   # from preset:wordpress: " << r.path << " stays open for the public front end";
            else if (r.users) {
                out << "   # " << r.users->users.size() << (r.users->users.size() == 1 ? " user" : " users") << " in " << r.users_path;
                std::size_t shown = 0;
                for (const auto& u : r.users->users) {
                    if (shown++ == 8) {
                        out << ", ...";
                        break;
                    }
                    out << (shown == 1 ? ": " : ", ") << u.name;
                    if (u.locked) out << " (locked)";
                    else if (u.expires) {
                        const std::time_t t = static_cast<std::time_t>(u.expires);
                        std::tm tm{};
                        gmtime_r(&t, &tm);
                        char date[16];
                        std::strftime(date, sizeof date, "%Y-%m-%d", &tm);
                        out << " (until " << date << ")";
                    }
                }
            }
            out << "\npath = " << toml_text(r.path) << "\n";
            if (r.exact) out << "match = \"exact\"\n";
            if (r.open) {
                out << "open = true\n";
                continue;
            }
            out << "users = " << toml_text(r.users_path) << "\nrealm = " << toml_text(r.realm) << "\n";
            if (!r.skip_text.empty()) print_list(out, "skip_for", r.skip_text);
            if (r.plain_http) out << "plain_http = \"allow\"   # passwords are asked over plain HTTP too\n";
            out << "credentials = \"" << (r.credentials == AuthRule::Credentials::pass ? "pass" : "strip") << "\"\n";
        }
        for (const auto& loc : site.locations) {
            out << "\n[[site.location]]";
            if (loc.origin == kAgensioOrigin) out << "  # from agensio: a .php no location runs, never sent as its source";
            else if (!loc.origin.empty()) out << "  # from " << loc.origin;
            else if (loc.path == "/" && !loc.exact && !loc.suffix) out << "  # implicit";
            out << "\n";
            const char* match = loc.exact ? "exact" : loc.suffix ? "suffix" : "prefix";
            out << "path = " << toml_text(loc.path) << "\nmatch = \"" << match << "\"\n";
            if (!loc.script_dir.empty()) out << "scripts_only_directly_in = \"" << loc.script_dir << "\"\n";
            if (!loc.allow_suffixes.empty()) print_list(out, "allow_suffixes", loc.allow_suffixes);
            if (!loc.alias.empty()) out << "alias = " << toml_text(loc.alias) << "\n";
            else if (!loc.root.empty()) out << "root = " << toml_text(loc.root) << "\n";
            print_list(out, "index", loc.index);
            if (loc.try_files.empty() && !site.try_files.empty()) out << "try_files = []\n";  // the file or a 404, not the site's list
            print_try_files(out, loc.try_files);
            // The site's upstream with a path in it is the location's by handler = "proxy" alone: on a line of the
            // location's own that path would stand for the location's, and not for the site's "/".
            const bool of_site = loc.kind == HandlerKind::proxy && loc.proxy.of_site && !loc.proxy.rewrite.empty();
            out << "handler = \"" << loc.handler << "\"" << (of_site ? "   # the site's upstream" : "") << "\n";
            if (loc.kind == HandlerKind::fastcgi) print_upstream(out, "fastcgi", loc.fastcgi, site);
            if (loc.kind == HandlerKind::cgi) print_upstream(out, "cgi", loc.cgi, site);
            if (loc.kind == HandlerKind::proxy) {
                if (!of_site) print_list(out, "upstream", upstream_origins(loc.proxy));
                print_upstream(out, "proxy", loc.proxy, site);
            }
            if (loc.priority) out << "priority = true\n";
            out << "methods = [\"";  // the Allow value's names as the list the key takes
            for (const char c : loc.allow) out << (c == ',' ? std::string("\"") + c : c == ' ' ? std::string(" \"") : std::string(1, c));
            out << "\"]\n";
            out << "hidden_files = " << (loc.hidden_files ? "true" : "false") << "\nsymlinks = \""
                << (loc.symlinks_deny ? "deny" : "allow") << "\"\n";
        }
    }
}

std::string check_access_path(std::string_view p) {
    if (p.empty() || p[0] != '/') return "'" + std::string(p.substr(0, 80)) + "' must start with '/'";
    if (p.size() > 255) return "'" + std::string(p.substr(0, 80)) + "...' is longer than 255 characters";
    for (const unsigned char c : p)
        if (c < 0x20 || c == 0x7f || c == '?' || c == '#' || c == '%' || c == ';' || c == '\\')
            return "'" + std::string(p) + "' holds a control character, '?', '#', '%', ';' or '\\'; write the path as it reads decoded";
    if (p.find("//") != std::string_view::npos || p.find("/./") != std::string_view::npos || p.find("/../") != std::string_view::npos ||
        p.ends_with("/.") || p.ends_with("/.."))
        return "'" + std::string(p) + "' must be a normalised path: no '//', no '.' or '..' segments";
    return "";
}

std::string access_entry(std::string_view text, const Config& cfg, std::vector<Cidr>& out, bool& any) {
    if (text == "any") {
        any = true;
        return "";
    }
    if (!text.empty() && text[0] == '@') {
        const auto it = cfg.address_sets.find(std::string(text.substr(1)));
        if (it == cfg.address_sets.end()) {
            std::string known;
            for (const auto& [name, list] : cfg.address_sets) known += (known.empty() ? " (" : ", ") + ("@" + name);
            return "no address set '" + std::string(text) + "' in [addresses]" + (known.empty() ? std::string(" (none defined)") : known + ")");
        }
        for (const auto& member : it->second) {
            Cidr c;
            std::string err;
            if (parse_cidr(member, c, err)) out.push_back(c);
        }
        return "";
    }
    Cidr c;
    std::string err;
    if (!parse_cidr(text, c, err)) return err + " (an address, a range such as 203.0.113.0/24, a set such as @office, or any)";
    out.push_back(c);
    return "";
}

std::string site_trusted_entry(const std::string& text, const Config& cfg, std::vector<Cidr>& out) {
    std::vector<Cidr> got;
    if (std::string why = trusted_entry(text, cfg, got); !why.empty()) return why;
    for (const Cidr& c : got) {
        if (std::none_of(cfg.trusted_proxies.begin(), cfg.trusted_proxies.end(), [&](const Cidr& o) { return c.within(o); }))
            return (text[0] == '@' ? c.text() + " (in " + text + ")" : text) +
                   " is not within [server] trusted_proxies: a site's list only narrows the server's, which root sets in the main file";
        out.push_back(c);
    }
    return "";
}

namespace {
bool overlaps(const Cidr& a, const Cidr& b) noexcept {
    if (a.v6 != b.v6) return false;
    unsigned bits = std::min(a.prefix, b.prefix);
    for (std::size_t i = 0; i < a.bytes.size() && bits > 0; ++i) {
        const unsigned take = bits >= 8 ? 8 : bits;
        const unsigned char mask = static_cast<unsigned char>(0xffu << (8 - take));
        if ((a.bytes[i] & mask) != (b.bytes[i] & mask)) return false;
        bits -= take;
    }
    return true;
}
}  // namespace

// Whether the kernel hands an IPv4 connection to port P to the IPv4 socket there and, when none is
// open, to the dual-stack [::]:P one: Linux with SO_REUSEPORT, where the server opens [::] dual-stack
// beside an IPv4 listener (server.cpp open_acceptor_socket). Elsewhere [::] is opened IPv6-only beside
// one and stays so until a restart.
static bool kernel_routes_families(const Config& cfg) {
#ifdef __linux__
    return cfg.reuse_port != "off";
#else
    (void)cfg;
    return false;
#endif
}

// A suffix location that is asked for nothing outside a directory of files, because "/" (or the directory
// its scripts are in) runs something and takes its whole subtree (Router::location; the alpha.164 report,
// F1). A deny is the one that matters: its line says 404 and the application answers. The others are told
// only when no path is left to them: beside a directory of files they are how such a site is written.
// Where "/" is files and a longer prefix runs something (a proxied /api/), a deny the site wrote is not asked
// below it (the alpha.165 report, F4): information, since to leave those paths to the application may be meant.
// Nothing is said of one whose line nobody wrote: agensio's own (deny_other_php, a managed file's beside its entry
// points) and a preset's (laravel's and grav's .php; the alpha.166 report, F1).
static void suffix_notices(const SiteConfig& site, std::vector<AccessNotice>& out) {
    std::string scratch;
    // What refuses an ending everywhere, or, where the pattern would refuse a script the site runs, in the directories meant.
    auto pattern_for = [&](const LocationConfig& s) {
        RefusePattern p;
        const LocationConfig* runs = nullptr;  // an entry point the pattern would refuse with the rest
        if (refuse::compile("*" + s.path, p).empty())
            for (const LocationConfig& e : site.locations)
                if (!runs && e.exact && e.kind != HandlerKind::static_ && refuse::segment_matches(p.tail.front(), std::string_view(e.path).substr(e.path.rfind('/') + 1))) runs = &e;
        return runs ? "refuse = [\"*" + s.path + "\"] would refuse " + runs->path + ", which the site runs: name the directories, refuse = [\"/DIR/**/*" + s.path +
                          "\"] (managed: rules.refuse), or leave those paths to what answers them now"
                    : "refuse = [\"*" + s.path + "\"] (managed: rules.refuse) answers 404 for them wherever they are, and the location can go";
    };
    for (const LocationConfig& s : site.locations) {
        if (!s.suffix || s.origin == kAgensioOrigin) continue;
        const bool deny = s.handler == "deny";
        const std::string path = (s.script_dir.empty() ? "/" : s.script_dir) + "x" + s.path;
        const LocationConfig& taker = Router::location(site, path);
        // The directories for which `asked` says yes, given the directory and what takes a path of this ending below it.
        auto directories = [&](auto asked) {
            std::string all;
            for (const LocationConfig& p : site.locations) {
                if (!s.script_dir.empty() || p.exact || p.suffix) continue;
                const std::string file = p.path + (p.path.back() == '/' ? "x" : "/x") + s.path;
                if (asked(p, Router::location(site, file)) && !refuse::decide(site, file, scratch)) all += (all.empty() ? "" : ", ") + p.path;
            }
            return all;
        };
        if (&taker == &s && deny && !(site.managed && s.origin.empty()) && !s.origin.starts_with("preset:")) {
            const std::string apart = directories([](const LocationConfig& p, const LocationConfig& to) { return &to == &p && p.kind != HandlerKind::static_; });
            if (!apart.empty())
                out.push_back({"suffix_location_not_asked", "info", site.server_names.front(),
                               site.server_names.front() + ": the location " + s.path + " (handler = \"deny\") answers 404 but not below " + apart +
                                   ": what runs there takes every path below it, a " + s.path + " path too",
                               "nothing to change if that is what is meant; if not, " + pattern_for(s)});
        }
        if (taker.exact || taker.suffix || taker.kind == HandlerKind::static_ || refuse::decide(site, path, scratch)) continue;
        const std::string below = directories([&](const LocationConfig&, const LocationConfig& to) { return &to == &s; });  // of files, where it is asked
        if (!deny && !below.empty()) continue;
        const std::string preset = s.origin.starts_with("preset:") ? "the " + site.app + " preset's " : "the ";
        const std::string takes = "the location " + location_name(taker) + " runs something (handler = \"" + taker.handler + "\") and takes every path below it";
        AccessNotice n{"suffix_location_not_asked", deny ? "warning" : "info", site.server_names.front(), {}, {}};
        if (deny) {
            n.text = n.site + ": " + preset + "location " + s.path + " (handler = \"deny\") answers 404 " + (below.empty() ? "for no path" : "below " + below + " alone") + ": " + takes +
                     ", so " + (below.empty() ? "a " : "any other ") + s.path + " path is answered there";
            n.fix = pattern_for(s);
        } else {
            n.text = n.site + ": no path reaches " + preset + "location " + s.path + " (handler = \"" + s.handler + "\"): " + takes;
            n.fix = "for it to answer in a directory, write that directory as a location of files (path = \"/assets/\"); otherwise remove it";
        }
        out.push_back(std::move(n));
    }
}

// What a location is to serve and refuse answers 404 for: a directory it covers whole, or an ending of the location's list
// (allow_suffixes, a managed site's rules.only_endings). Refuse decides, and the site's two lines say opposite things (the
// alpha.165 report, F5). Until alpha.166 such a file was refused at load, so one word or one folder left the whole site
// out, and a site refusing something of Grav's could not take its copy of that preset (the alpha.166 report, F5). The
// lines the site wrote only: a preset's, and a list a location below it takes from it, are what the preset would
// serve, of which the site refuses what it likes.
std::vector<AccessNotice> ending_notices(const SiteConfig& site) {
    std::vector<AccessNotice> out;
    if (site.refuse.empty()) return out;
    const PhpPreset* preset = php_preset(site.app);
    const std::string& name = site.server_names.front();
    std::string scratch;
    auto refused_by = [&](const RefusePattern& p) { return (p.preset ? "the " + site.app + " preset's " : "") + "refuse '" + p.text + "' answers 404 for every "; };
    auto or_pattern = [&](const RefusePattern& p) { return p.preset ? "; " + refuse_advice(site, p) : ", or take '" + p.text + "' out of " + (site.managed ? "rules.refuse" : "refuse"); };
    for (const LocationConfig& l : site.locations) {
        if (l.exact || l.suffix || l.origin.starts_with("preset:")) continue;
        const bool ruled = site.managed && l.origin.empty();  // what the control plane wrote the location from
        if (const RefusePattern* whole = refused_whole(site, l.path, true, scratch)) {
            const char* rule = !l.allow_suffixes.empty() ? "rules.only_endings" : l.kind == HandlerKind::proxy ? "stream_paths" : "rules.cache";
            out.push_back({"location_refused", "warning", name, name + ": the location " + location_name(l) + " serves nothing: " + refused_by(*whole) + "path it takes",
                           (ruled ? "take " + l.path + " out of " + rule : std::string("remove the location")) + or_pattern(*whole)});
            continue;
        }
        const Shield* owner = preset ? nearest_shield(*preset, l.path) : nullptr;
        if (owner && owner->allow && l.allow_suffixes == *owner->allow) continue;
        std::vector<std::pair<const RefusePattern*, std::string>> by;  // the endings each pattern refuses there
        for (const std::string& e : l.allow_suffixes) {
            const RefusePattern* p = refuses_ending(site.refuse, l.path.back() == '/' ? l.path : l.path + "/", e);
            if (!p) continue;
            const auto known = std::find_if(by.begin(), by.end(), [&](const auto& b) { return b.first == p; });
            if (known == by.end()) by.emplace_back(p, e);
            else known->second += ", " + e;
        }
        const std::string list = ruled ? "rules.only_endings" : "allow_suffixes";
        for (const auto& [p, endings] : by)
            out.push_back({"ending_refused", "warning", name,
                           name + ": the location " + location_name(l) + " lists " + endings + " in " + list + ", but " + refused_by(*p) + "such file, so none is served there",
                           "take " + endings + " out of " + list + or_pattern(*p)});
    }
    return out;
}

// A script the site sends people to and PHP does not run, with nothing said of it before 2026-12-22: the
// .php a try_files falls back to, where a location of the site's own stands in place of the preset's
// (WordPress with one for /forms/ alone: every page a 404), and the index where an ending in capitals takes
// .php and runs none of it, or on a site without a PHP preset, whose index its own line names: the first name
// there, the others being names to try. Then a `php` table no location uses. The routing is what the lines say;
// an index that a preset's directories of scripts leave out is said nowhere, being a default nobody wrote.
static void script_notices(const SiteConfig& site, std::vector<AccessNotice>& out) {
    if (site.locations.empty()) return;  // a loaded site has its "/"; one a test builds may not
    const std::string& name = site.server_names.front();
    const LocationConfig* own = nullptr;  // the site's own .php location, and the directories it is written for
    std::string dirs;
    bool runs = false;
    for (const LocationConfig& l : site.locations) {
        runs = runs || l.kind == HandlerKind::fastcgi || l.kind == HandlerKind::cgi;
        if (!l.suffix || !Headers::iequals(l.path, ".php") || (!l.origin.empty() && !l.origin.starts_with("root:"))) continue;
        own = &l;
        if (!l.script_dir.empty()) dirs += (dirs.empty() ? "" : ", ") + l.script_dir;
    }
    const PhpPreset* preset = php_preset(site.app);
    const std::string replaced = own && preset && preset->any_php ? "the " + site.app + " preset's" : "";
    // A location of files whose try_files never looks at the file ("=404" alone) sends no source.
    auto looks = [](const LocationConfig& l) {
        return l.try_files.empty() || std::any_of(l.try_files.begin(), l.try_files.end(), [](const TryStep& t) { return t.kind == TryStep::Kind::uri; });
    };
    std::set<std::string> said;
    std::string scratch;
    auto judge = [&](const std::string& script, const std::string& why, bool index) {
        const LocationConfig& l = Router::location(site, script);
        const bool capitals = l.suffix && l.kind != HandlerKind::static_ && !script.ends_with(l.path);  // FcgiHandler::start, CgiHandler::start
        if (!script.ends_with(".php") || (!capitals && ((index && preset) || l.kind != HandlerKind::static_)) || !said.insert(script).second) return;
        AccessNotice n{"script_not_run", "warning", name, name + ": PHP does not run " + script + ", " + why + ": ", {}};
        if (capitals) n.text += "the location " + location_name(l) + " takes it and runs only a script whose name ends with " + l.path + " as written";
        else if (l.handler != "deny") n.text += "the location " + location_name(l) + (looks(l) ? " sends it as its source (handler = \"static\")" : " never sends it (its try_files has no \"$uri\")");
        else if (!dirs.empty()) n.text += "the location " + location_name(*own) + " takes the scripts directly in " + dirs + " alone, and any other is 404";
        else n.text += "the location " + location_name(l) + " answers 404 (handler = \"deny\")";
        if (!replaced.empty()) n.text += ", and it stands in place of " + replaced + ", which runs every script";
        const std::string exact = "path = \"" + script + "\", match = \"exact\", handler = \"fastcgi\"", without = ", or take that location out, and " + replaced + " runs every script again";
        if (capitals) n.fix = "write path = \".php\"";
        else if (replaced.empty())  // with the socket where the site has none: the location alone would not load (the alpha.166 report, F4)
            n.fix = (site.php.configured || !site.user.empty() ? "add a location for it: "
                                                               : "say where php-fpm listens, php = { socket = \"unix:/run/php/php-fpm.sock\" } on the site, and add a location for it: ") + exact;
        else if (!dirs.empty()) n.fix = "add one after it for the scripts of every other directory: path = \".php\", match = \"suffix\", handler = \"fastcgi\"" + without;
        else n.fix = "add a location for each script that runs: " + exact + without;
        out.push_back(std::move(n));
    };
    for (const LocationConfig& l : site.locations) {
        if (l.kind != HandlerKind::static_) continue;
        for (const TryStep& step : l.try_files)
            if (step.kind == TryStep::Kind::fallback) judge(step.target, "where try_files sends a path that is no file", false);
        if (l.path == "/" && !l.exact)
            for (const std::string& i : l.index) {
                if (refuse::decide(site, "/" + i, scratch)) continue;  // passed over: neither run nor sent
                judge("/" + i, "the site's index", true);
                if (!preset) break;
            }
    }
    const LocationConfig& any = Router::location(site, "/index.php");
    if (!said.empty() || runs || !site.php.configured || any.kind != HandlerKind::static_) return;
    out.push_back({"script_not_run", "warning", name,
                   name + " has a php table and no location has PHP run a script: /index.php " + (any.handler == "deny" ? "is 404" : looks(any) ? "is sent as its source" : "is not served") + ", and so is any other",
                   "add a location for the scripts that run (path = \".php\", match = \"suffix\", handler = \"fastcgi\", or an exact path each), or take the php table out"});
}

std::vector<AccessNotice> access_notices(const Config& cfg) {
    std::vector<AccessNotice> out;
    Cidr loop4, loop6;
    std::string err;
    parse_cidr("127.0.0.1", loop4, err);
    parse_cidr("::1", loop6, err);
    const bool loopback_trusted = in_any(cfg.trusted_proxies, asio::ip::make_address("127.0.0.1")) ||
                                  in_any(cfg.trusted_proxies, asio::ip::make_address("::1"));
#ifdef AGENSIO_HAS_AUTH
    // A users file is noted once whichever sites read it (a domain's plain and TLS sites, the
    // alpha.61 report's finding 2): the note's index and the sites that read the file.
    std::map<std::string, std::pair<std::size_t, std::vector<std::string>>> mixed;
#endif
    // Root's [mime_types] may give an ending a type browsers run scripts in, which a site may not
    // (mime_entry_problem): said, since an uploaded file of that ending becomes a page or a script.
    for (const auto* table : {&cfg.mime_types.endings, &cfg.mime_types.paths})
        for (const auto& [key, t] : *table)
            if (scriptable_type(t.type) && !scriptable_type(mime_for_path(key[0] == '/' ? key : "/x." + key)))
                out.push_back({"mime_type_scriptable", "warning", "",
                               "[mime_types] gives " + key + " the type " + t.type + ", which browsers run scripts in: a file of that " +
                                   (key[0] == '/' ? std::string("path") : std::string("ending")) +
                                   " a visitor can upload becomes a page or a script on the site's origin; keep it to files the sites' owners write"});
    for (const auto& a : cfg.accounts_in_server_group) out.push_back({"site_account_in_server_group", "warning", a.site, a.message, a.fix});
    for (const auto& site : cfg.sites) {
        const std::string& name = site.server_names.front();
        // A path listed as public that the site's own refuse pattern answers 404 (2026-10-17): the two
        // keys say opposite things, and the file is not public.
        for (const auto& p : site.public_archives)
            if (const RefusePattern* r = refuse::match(site.refuse, p.back() == '/' ? p + "x" : p))
                out.push_back({"public_archive_refused", "warning", name,
                               name + " lists " + p + " in public_archives, and " + (r->preset ? "the " + site.app + " preset's refuse '" : "its refuse pattern '") + r->text +
                                   "' answers 404 for it: it is not public; " +
                                   (r->preset ? "take it out of public_archives, or give the file a name the preset does not refuse"
                                              : "take it out of one of the two (refuse to keep it from everyone, public_archives to publish it)")});
        suffix_notices(site, out);
        script_notices(site, out);
        for (AccessNotice& n : ending_notices(site)) out.push_back(std::move(n));
        // A script below an alias (docs/design-refusals.md 14.2): its location looks for it under its own
        // root, not the alias, as nginx's does without ^~. Said where one would take such a path and no
        // pattern refuses it.
        for (const LocationConfig& a : site.locations) {
            if (a.alias.empty() || a.kind != HandlerKind::static_) continue;
            for (const LocationConfig& s : site.locations) {
                if (!s.suffix || (s.kind != HandlerKind::fastcgi && s.kind != HandlerKind::cgi)) continue;
                const std::string path = (s.script_dir.starts_with(a.path) ? s.script_dir : a.path) + "x" + s.path;
                std::string scratch;
                if (&Router::location(site, path) != &s || refuse::decide(site, path, scratch)) continue;
                out.push_back({"alias_script_location", "info", name,
                               name + ": a " + s.path + " file asked for below " + a.path + " goes to the script location " + s.path + ", which looks for it under " + s.root +
                                   ", not under the alias " + a.alias + "; if no script is meant to run there, write refuse = [\"" + a.path + "**/*" + s.path + "\"]"});
            }
        }
        bool v6_listener = false;
        for (const auto& l : site_addresses(site)) v6_listener = v6_listener || std::count(l.begin(), l.end(), ':') > 1;  // stored unbracketed: "::1:443"
        for (const auto& r : site.access) {
            const std::string rule = "rule " + r.path + (r.exact ? " (exact)" : "");
            if (!r.exact && r.path == "/")
                out.push_back({"access_site_restricted", "info", name, name + " is restricted as a whole (" + rule + "): only the addresses it allows reach any page"});
            if (r.any || r.allow.empty()) continue;
            bool v4 = false, v6 = false, warned_proxy = false, warned_loop = false;
            for (const auto& c : r.allow) {
                (c.v6 ? v6 : v4) = true;
                for (const auto& t : cfg.trusted_proxies)
                    if (!warned_proxy && overlaps(c, t)) {
                        out.push_back({"access_allows_proxy", "warning", name, name + " " + rule + " allows " + c.text() + ", which holds the trusted proxy " + t.text() +
                                       ": a request the proxy sends without X-Forwarded-For is judged by the proxy's own address and passes; allow the clients, not the proxy"});
                        warned_proxy = true;
                    }
                if (!warned_loop && !loopback_trusted && (overlaps(c, loop4) || overlaps(c, loop6))) {
                    out.push_back({"access_loopback", "warning", name, name + " " + rule + " allows " + c.text() +
                                   ": a local proxy or tunnel (cloudflared, an SSH forward, a sidecar) makes every client it carries look local and pass; trust it in server.trusted_proxies so the real client is judged"});
                    warned_loop = true;
                }
                if (c.v6 && c.prefix == 128)
                    out.push_back({"access_single_ipv6", "info", name, name + " " + rule + " allows the single IPv6 address " + c.text() +
                                   ": IPv6 privacy addresses change daily; the office's /64 is the stable form"});
            }
            if (v4 && !v6 && v6_listener)
                out.push_back({"access_ipv4_only", "info", name, name + " " + rule + " allows IPv4 addresses only, and the site listens on IPv6 too: a client that arrives over IPv6 is refused; add its IPv6 range if it has one"});
        }
        // An exact rule on a PHP script that a proxied location serves (2026-10-09, the alpha.58
        // report's finding 1): agensio runs no script there, so the rule covers that path alone
        // (access::script_of); the application behind the proxy may run /x.php/y as /x.php. A site
        // previewed with its rules alone (control::access_notices_for) has no locations to ask.
        auto proxied_script = [&](const std::string& path) {
            return !site.locations.empty() && path.size() > 4 &&
                   access::iequal_prefix(std::string_view(path).substr(path.size() - 4), ".php") &&
                   Router::location(site, path).kind == HandlerKind::proxy;
        };
        auto proxied_notice = [&](const std::string& kind, const std::string& path) {
            out.push_back({"exact_rule_proxied_script", "info", name,
                           name + " exact " + kind + " rule " + path + " is on a proxied location: agensio runs no script there and judges " + path +
                               " alone; if the application behind it runs " + path + "/... as the same script, a prefix rule covers both"});
        };
        for (const auto& r : site.access)
            if (r.exact && !r.any && proxied_script(r.path)) proxied_notice("access", r.path);
        for (const auto& r : site.auth)
            if (r.exact && !r.open && proxied_script(r.path)) proxied_notice("password", r.path);
        // Passwords asked over plain HTTP on a listener the network reaches (plain_http = "allow"):
        // they cross it readable. Here so -t says it too, and judged by the address: [::1] is
        // loopback like 127.0.0.1 (the alpha.58 report's finding 4). A site whose plain HTTP
        // redirects never asks there; a TLS site serving it (http = "serve") asks on its plain addresses.
        if (site.http == SiteConfig::Http::serve) {
            std::string outside;
            for (const auto& l : site.tls ? site.http_listen : site.listen)
                if (!loopback_listen(l)) outside += (outside.empty() ? "" : ", ") + display_listen(l);
            if (!outside.empty())
                for (const auto& r : site.auth)
                    if (!r.open && r.plain_http)
                        out.push_back({"auth_plain_http", "warning", name,
                                       "passwords on " + r.path + " are asked over plain HTTP (plain_http) on " + outside +
                                           ": anyone on the network path can read them, and the browser sends them again with every request"});
        }
#ifdef AGENSIO_HAS_AUTH
        // A users file whose hashes differ in method or cost (the alpha.58 report's finding 6): an
        // unknown name is checked against the first usable entry, so it takes that entry's time,
        // and a wrong password for a user of another kind answers in another time, which tells a
        // guesser that the name exists. Once per file, naming the sites that read it; the tools
        // write yescrypt alone.
        std::vector<const AuthUserFile*> seen;
        for (const auto& r : site.auth) {
            if (r.open || !r.users || std::find(seen.begin(), seen.end(), r.users.get()) != seen.end()) continue;
            seen.push_back(r.users.get());
            if (auto m = mixed.find(r.users_path); m != mixed.end()) {
                m->second.second.push_back(name);
                continue;
            }
            const auth::User* first = nullptr;
            for (const auto& u : r.users->users)
                if (!u.locked) {
                    first = &u;
                    break;
                }
            if (!first) continue;
            const std::string kind = auth::hash_kind(first->hash);
            std::string others;
            for (const auto& u : r.users->users)
                if (!u.locked && &u != first && auth::hash_kind(u.hash) != kind)
                    others += (others.empty() ? "" : ", ") + u.name + " (" + auth::hash_kind(u.hash) + ")";
            if (!others.empty()) {
                mixed[r.users_path] = {out.size(), {name}};
                out.push_back({"auth_users_mixed_methods", "info", name,
                               r.users_path + " mixes hash methods or costs: an unknown name is checked against " + first->name + "'s " + kind +
                                   ", so a wrong password for " + others + " answers in another time, which tells a guesser those names exist"});
            }
        }
#endif
    }
#ifdef AGENSIO_HAS_AUTH
    for (const auto& [file, at] : mixed) {
        const auto& sites = at.second;
        if (sites.size() < 2) continue;
        std::string list;
        for (std::size_t i = 0; i < sites.size(); ++i) list += (i == 0 ? "" : i + 1 == sites.size() ? " and " : ", ") + sites[i];
        out[at.first].text += " (read by " + list + ")";
    }
#endif
    // keep_conn set by hand on a generated pool where kept connections can leave a request without a
    // child: an ondemand pool (off by default there, the alpha.66 report), or more connections than
    // children (max_connections x workers). Requests wait for read_timeout. Once per pool.
    std::set<std::string> pools;
    const unsigned workers = cfg.workers ? cfg.workers : available_cpus();
    for (const auto& s : cfg.sites) {
        if (!s.pool.generated || !s.php.options.keep_conn || !pools.insert(s.pool.name).second) continue;
        const std::string name = s.server_names.front();
        const unsigned long held = static_cast<unsigned long>(s.php.options.max_connections) * workers;
        if (s.pool.pm == "ondemand")
            out.push_back({"php_keep_conn_ondemand", "warning", name,
                           "site " + name + ": keep_conn = true on its ondemand php-fpm pool " + s.pool.name +
                               ": php-fpm forks one child per event on the pool's socket and a child holding a kept connection never "
                               "takes another, so PHP requests that open connections together can wait until read_timeout (504)"});
        else if (held > s.pool.children)
            out.push_back({"php_keep_conn_exceeds_children", "warning", name,
                           "site " + name + ": keep_conn = true with max_connections " + std::to_string(s.php.options.max_connections) + " on " +
                               std::to_string(workers) + " worker(s) can hold " + std::to_string(held) + " connections to its php-fpm pool " +
                               s.pool.name + " of " + std::to_string(s.pool.children) +
                               " children: a child holding a kept connection takes no other, so a request on the others can wait until "
                               "read_timeout (504)"});
    }
    // A site on [::]:P with no IPv4 address on P, next to sites on an IPv4 address with that port:
    // the kernel gives an IPv4 connection to the IPv4 socket, so it never reaches this site (the
    // cookbook report of 2026-10-09; without SO_REUSEPORT the server opens [::] IPv6-only there).
    // Which IPv4 listeners cut it off: with SO_REUSEPORT (Linux) [::]:P is dual-stack beside them and
    // takes what no more specific socket does, so only 0.0.0.0:P takes every IPv4 connection (a site on
    // 127.0.0.1:P takes loopback alone); without it [::]:P is opened IPv6-only beside any IPv4 listener.
    const bool families_routed = kernel_routes_families(cfg);
    // An address this machine does not have (net/free_bind.hpp): once, with the sites on it.
    std::map<std::string, std::vector<const SiteConfig*>> on;
    for (const auto& site : cfg.sites)
        for (const auto* list : {&site.listen, &site.http_listen})
            for (const auto& l : *list) on[l].push_back(&site);
    const HostAddresses host = host_addresses();
    for (const auto& [listen, sites] : on) {
        if (address_here(listen, host)) continue;
        const std::string name = sites.front()->server_names.front(), others = sites.size() > 1 ? " and " + std::to_string(sites.size() - 1) + " more" : "";
        out.push_back({"listen_address_missing", "warning", name,
                       display_listen(listen) + ", where " + name + others + " listens, is an address this machine does not have: " +
                           (kFreeBind ? "nobody reaches the site there until it does" : "the server cannot start with it"),
                       "correct the address (site_update listen_tls, listen_plain, or listen_default for the server's; else the listen line in " + sites.front()->source +
                           "), or give it to the machine; one that comes up later needs no reload"});
    }
    // An IPv4 address of a site's own that cuts other sites of its port off IPv4: 0.0.0.0 always; with
    // SO_REUSEPORT also the host's one IPv4 address outside visitors reach (the alpha.121 report: a
    // site on the VPS's only public address cut the others off and nothing said so), since the kernel
    // hands the specific socket every connection sent to it and from outside there is nowhere else; a
    // loopback address or one of several never; without SO_REUSEPORT any IPv4 listener, since [::] is
    // opened IPv6-only beside it.
    // The IPv6 side (the alpha.123 report): with SO_REUSEPORT a site on the host's one global IPv6
    // address takes every outside IPv6 connection of its port the same way, and the sites on [::]:P
    // answer over IPv4 only. Without SO_REUSEPORT the start cannot bind [::]:P beside it on Linux, so
    // nothing is split silently there.
    auto cuts_off = [&](const asio::ip::address& a) {
        if (a.is_v6()) return families_routed && !a.is_loopback() && !a.is_unspecified() && host.ipv6.size() == 1 && host.ipv6.front() == a.to_string();
        if (a.to_v4().is_unspecified() || !families_routed) return true;
        if (a.is_loopback()) return false;
        return host.ipv4.size() == 1 && host.ipv4.front() == a.to_string();
    };
    auto endpoint_of = [](const std::string& listen, asio::ip::address& addr, std::string& port) {  // stored "[::]:443"
        std::string host_text;
        if (!split_listen(listen, host_text, port)) return false;
        asio::error_code ec;
        addr = asio::ip::make_address(host_text, ec);
        return !ec;
    };
    // The way back for one site: the managed command as it runs, or the hand-written file's line (the
    // alpha.121 report: the fix gave the command without --yes, and sent a main-file site to sites.d).
    auto hand_back = [](const SiteConfig& s) {
        return s.managed ? "agensio ctl site-update " + s.server_names.front() + " --listen-default --yes --reason \"the server's addresses\""
                         : "remove the listen line of " + s.server_names.front() + " in " + s.source + " and reload";
    };
    // The addresses that cut others off, per port, with the sites on each. A specific one (the host's
    // address, with SO_REUSEPORT) cuts off every site of the port without it, on [::] and on 0.0.0.0
    // alike (the alpha.122 report: 0.0.0.0 added to a site cut off by 192.0.2.10 helped nothing, the
    // kernel prefers the specific socket); 0.0.0.0, or any IPv4 listener without SO_REUSEPORT, cuts
    // off the sites with no IPv4 address there. A site on the server's defaults is never the cause.
    struct Splitter {
        std::string listen, host_text;  // "192.0.2.10:443", "192.0.2.10"
        bool specific = false;
        std::vector<const SiteConfig*> sites;    // the sites with this address of their own
        std::vector<const SiteConfig*> victims;  // the sites it cuts off on its port
        // Every site cut off can list the address too, which shares the socket: true while none of them is
        // managed, since a managed site takes one address per kind and cannot list both (the alpha.123
        // report: the advice to list it sent a managed site to edit its file, and once the hand-written
        // ones had followed it, health told them to remove their line again).
        bool joinable = true;
        std::string managed_victims;  // their names, for the text saying why the hand-back is the way
        bool v6 = false;              // an IPv6 address: it cuts the others off IPv6
    };
    std::map<std::string, std::vector<Splitter>> splitters;  // port -> the addresses on it that cut others off
    for (const auto& site : cfg.sites) {
        if (site.listen_default) continue;
        for (const auto& l : site_addresses(site)) {
            asio::ip::address a;
            std::string p;
            if (!endpoint_of(l, a, p) || !cuts_off(a)) continue;
            auto& v = splitters[p];
            auto it = std::find_if(v.begin(), v.end(), [&](const Splitter& s) { return s.host_text == a.to_string(); });
            if (it == v.end()) {
                v.push_back({l, a.to_string(), a.is_v6() || (families_routed && !a.to_v4().is_unspecified()), {}});
                it = v.end() - 1;
                it->v6 = a.is_v6();
            }
            if (std::find(it->sites.begin(), it->sites.end(), &site) == it->sites.end()) it->sites.push_back(&site);
        }
    }
    // What a site has on a port: [::], 0.0.0.0, its specific addresses of each family.
    struct OnPort {
        bool any6 = false, any4 = false;
        std::set<std::string> v4, v6;
    };
    auto on_ports = [&](const SiteConfig& site) {
        std::map<std::string, OnPort> m;
        for (const auto& l : site_addresses(site)) {
            asio::ip::address a;
            std::string p;
            if (!endpoint_of(l, a, p)) continue;
            OnPort& o = m[p];
            if (a.is_v6() && a.to_v6().is_unspecified()) o.any6 = true;
            else if (a.is_v6()) o.v6.insert(a.to_string());
            else if (a.is_v4()) {
                o.v4.insert(a.to_string());
                if (a.to_v4().is_unspecified()) o.any4 = true;
            }
        }
        return m;
    };
    // Whether the splitter cuts a site off, by what the site has on the port: a specific address, every
    // site answering outside at all ([::] or 0.0.0.0) without it; 0.0.0.0, the sites with no IPv4 there.
    auto cut_by = [](const Splitter& s, const OnPort& o) {
        if (s.v6) return o.any6 && !o.v6.count(s.host_text);  // IPv6 reaches a site only through [::] or an address of its own
        if (s.specific) return (o.any6 || o.any4) && !o.v4.count(s.host_text);
        return o.any6 && o.v4.empty();
    };
    auto on_text = [](const OnPort& o, const std::string& p) {
        return std::string(o.any6 ? "[::]:" + p : "") + (o.any6 && o.any4 ? " and " : "") + (o.any4 ? "0.0.0.0:" + p : "");
    };
    for (auto& [p, list] : splitters)
        for (Splitter& s : list)
            for (const auto& o : cfg.sites) {
                if (std::find(s.sites.begin(), s.sites.end(), &o) != s.sites.end()) continue;
                const auto ports = on_ports(o);
                const auto it = ports.find(p);
                if (it == ports.end() || !cut_by(s, it->second)) continue;
                s.victims.push_back(&o);
                if (o.managed) {
                    s.joinable = false;
                    s.managed_victims += (s.managed_victims.empty() ? "" : ", ") + o.server_names.front();
                }
            }
    // How the address is described: the default route's interface when the host has one (the alpha.123
    // report: an address held on another interface, a floating one, is reachable too).
    const std::string one_address = host.routed ? "the one IPv4 address of the interface with the default route" : "the host's one IPv4 address apart from loopback";
    const std::string one_address6 = host.routed6 ? "the one global IPv6 address of the interface with the default route" : "the host's one global IPv6 address";
    auto names_of = [](const std::vector<const SiteConfig*>& sites, const SiteConfig* except) {
        std::string n;
        for (const SiteConfig* s : sites)
            if (s != except) n += (n.empty() ? "" : ", ") + s->server_names.front();
        return n;
    };
    auto ways_of = [&](const std::vector<const SiteConfig*>& sites) {
        std::string w;
        for (const SiteConfig* s : sites) w += (w.empty() ? "" : "; ") + hand_back(*s);
        return w;
    };
    // Whether a site is cut off on port p by a splitter of the family (v6: IPv6 clients), not counting
    // the splitters the site holds itself.
    auto cut_on = [&](const SiteConfig& site, const std::string& p, const OnPort& o, bool v6) {
        const auto found = splitters.find(p);
        if (found == splitters.end()) return false;
        for (const Splitter& s : found->second)
            if (s.v6 == v6 && std::find(s.sites.begin(), s.sites.end(), &site) == s.sites.end() && cut_by(s, o)) return true;
        return false;
    };
    // The sites cut off: one notice per site, port and family, listen_ipv6_only for IPv4 clients lost and
    // listen_ipv4_only for IPv6 ones, naming the sites to hand back. The second way, every site cut off
    // listing the address too so they share its socket, is offered only where it can be finished: no
    // site cut off is managed (one address of its own per kind).
    for (const auto& site : cfg.sites) {
        for (const auto& [p, o] : on_ports(site)) {
            const auto found = splitters.find(p);
            if (found == splitters.end()) continue;
            for (const bool v6 : {false, true}) {
                std::vector<const SiteConfig*> causers, fellows;  // the sites to hand back; the others cut off with this one
                std::string join;  // the address this site could add: the specific one, else 0.0.0.0
                bool specific = false, joinable = true;
                std::string managed;
                for (const Splitter& s : found->second) {
                    if (s.v6 != v6 || std::find(s.sites.begin(), s.sites.end(), &site) != s.sites.end() || !cut_by(s, o)) continue;
                    for (const SiteConfig* c : s.sites)
                        if (std::find(causers.begin(), causers.end(), c) == causers.end()) causers.push_back(c);
                    for (const SiteConfig* v : s.victims)
                        if (v != &site && std::find(fellows.begin(), fellows.end(), v) == fellows.end()) fellows.push_back(v);
                    joinable = joinable && s.joinable;
                    if (!s.managed_victims.empty() && managed.find(s.managed_victims) == std::string::npos) managed += (managed.empty() ? "" : ", ") + s.managed_victims;
                    if (s.specific && !specific) {
                        join = s.listen;
                        specific = true;
                    } else if (join.empty()) {
                        join = "0.0.0.0:" + p;
                    }
                }
                if (causers.empty()) continue;
                const std::string& name = site.server_names.front();
                const std::string others = names_of(causers, nullptr), with = names_of(fellows, nullptr);
                const std::string listed = "listen = [\"[::]:" + p + "\", \"" + join + "\"]";
                const char* family = v6 ? "IPv6" : "IPv4";
                const char* other = v6 ? "IPv4" : "IPv6";
                // What is left of the site from outside: the other family, unless a splitter of that family
                // cuts it off too (or, for IPv4 lost, it has no [::] for IPv6).
                const bool other_left = v6 ? !cut_on(site, p, o, false) : (o.any6 && !cut_on(site, p, o, true));
                std::string advice;  // the text's second way, when there is one
                if (joinable)
                    advice = ", or add " + join + " to this site's listen to serve " + family + " clients too" + (with.empty() ? std::string() : " (as every other site cut off there must: " + with + ")");
                else if (!site.managed)
                    advice = "; adding " + join + " to the sites cut off cannot be finished, since " + managed + (managed.find(',') == std::string::npos ? " is a managed site, which takes" : " are managed sites, which take") +
                             " one address of its own per kind";
                out.push_back({v6 ? "listen_ipv4_only" : "listen_ipv6_only", "warning", name,
                               name + " listens on " + on_text(o, p) + " and not on " + (specific ? join + ", " + (v6 ? one_address6 : one_address) : "an IPv4 address with that port") +
                                   ", while other sites listen " + (specific ? "there" : "on IPv4 there") + " (" + others + "): " +
                                   (other_left ? "it is reachable over " + std::string(other) + " only" : "from outside it is reachable on no address") + " (an " + family + " connection goes to the " +
                                   (specific ? "most specific" : "IPv4") + " listener); give those sites the server's addresses (1c), one after another" + advice,
                               "hand the sites on " + (specific ? join : "IPv4 there") + " back to the server's addresses, one after another, in one go: " + ways_of(causers) +
                                   " (MCP site_update with listen_tls: \"\" and listen_plain: \"\" for a managed site); a site handed back answers over " + other + " only until the last leaves" +
                                   (families_routed || v6 ? "" : "; without SO_REUSEPORT a restart follows") +
                                   (joinable ? ". Or every site cut off there lists that address too, which shares its socket: " + name + (with.empty() ? "" : ", " + with) + ", each " + listed : std::string())});
            }
        }
    }
    // The other side of it (2026-11-03, docs/configuration.md 1c): the site with the address of its own
    // that cuts the others off is the cause and is named, with the way and the order (each site handed
    // back answers over the other family only until the last leaves the address, whose socket then
    // closes: one loop). A site
    // that lists the address beside [::]:P has joined it: it is told who still lacks the address, never
    // to remove a line the advice gave it (the alpha.123 report's loop).
    for (const auto& [p, list] : splitters)
        for (const Splitter& s : list)
            for (const SiteConfig* site : s.sites) {
                const std::size_t count = s.victims.size();
                const char* family = s.v6 ? "IPv6" : "IPv4";
                const char* other = s.v6 ? "IPv4" : "IPv6";
                // Whether every site cut off keeps the other family: [::] for IPv6 (an IPv4 split), the
                // dual-stack [::] for IPv4 (an IPv6 split), in either case unless a splitter of that family
                // cuts it off too.
                bool all_other = true;
                for (const SiteConfig* v : s.victims) {
                    const auto ports = on_ports(*v);
                    const OnPort& vo = ports.at(p);
                    all_other = all_other && (s.v6 ? !cut_on(*v, p, vo, false) : vo.any6 && !cut_on(*v, p, vo, true));
                }
                const std::string victims = names_of(s.victims, nullptr);
                // The server's own [::]:P, named in the main file, is open and cut off the same way, with or
                // without a site on it yet.
                const bool servers = (cfg.listen_tls_explicit && std::find(cfg.listen_tls.begin(), cfg.listen_tls.end(), "[::]:" + p) != cfg.listen_tls.end()) ||
                                     (cfg.listen_plain_explicit && std::find(cfg.listen_plain.begin(), cfg.listen_plain.end(), "[::]:" + p) != cfg.listen_plain.end());
                if (!count && !servers) continue;
                const bool whole = s.host_text == "0.0.0.0";
                const std::string& name = site->server_names.front();
                const auto own = on_ports(*site);
                const bool joined = own.count(p) && own.at(p).any6;
                const std::string partners = names_of(s.sites, site);  // the others holding the address
                std::string sharers = partners;  // the same in a sentence: "c.test and *" (the alpha.127 report)
                if (const std::size_t last = sharers.rfind(", "); last != std::string::npos) sharers.replace(last, 2, " and ");
                // No site cut off, and this one lists the address beside [::]:P as the sites cut off were told
                // to: nothing to tell it while another holder has the address alone, which carries the note on
                // what a site added later meets (the alpha.124 report: each site that took the way was told to
                // remove the line it had been told to add).
                if (!count && joined) {
                    bool unjoined = false;
                    for (const SiteConfig* h : s.sites) {
                        const auto hp = on_ports(*h);
                        unjoined = unjoined || !hp.count(p) || !hp.at(p).any6;
                    }
                    if (unjoined) continue;
                }
                // One site on the address: its own way, said once (the same report's small item); several:
                // every site's, each once (the alpha.125 report: the site's own came first and again inside).
                const bool alone = s.sites.size() == 1;
                const bool any_managed = std::any_of(s.sites.begin(), s.sites.end(), [](const SiteConfig* h) { return h->managed; });
                const std::string closes = families_routed ? " and [::]:" + p + " takes " + family + " too" : "; without SO_REUSEPORT [::]:" + p + " then stays IPv6-only until a restart";
                const std::string once_left = ": once it leaves, the socket of " + s.listen + " closes" + closes;
                const std::string all_ways = alone ? hand_back(*site) + (site->managed ? " (MCP site_update with listen_tls: \"\" and listen_plain: \"\")" : "") + once_left
                                                   : "Hand back every site on " + s.listen + " one after another, in one go (" + ways_of(s.sites) +
                                                         (any_managed ? "; MCP site_update with listen_tls: \"\" and listen_plain: \"\" for a managed site" : "") +
                                                         "): a site handed back answers over " + other + " only until the last leaves and that socket closes" +
                                                         (families_routed ? ", when [::]:" + p + " takes " + family + " too" : "; without SO_REUSEPORT [::]:" + p + " then stays IPv6-only until a restart");
                const std::string listed = "listen = [\"[::]:" + p + "\", \"" + s.listen + "\"]";
                const std::string cut = count ? victims + (count == 1 ? " is" : " are") + (all_other ? " reachable over " + std::string(other) + " only" : " cut off from " + std::string(family) + " clients")
                                              : "no site is cut off now, but the server's [::]:" + p + ", which a site without a listen of its own takes, would answer such a site over " + other + " only";
                if (joined && count && s.specific) {
                    out.push_back({"listen_family_split", "warning", name,
                                   name + " lists " + s.listen + " beside [::]:" + p + ", sharing the socket " + (partners.empty() ? "it opens" : "of " + partners) + ": " + cut +
                                       (s.joinable ? ", since they still lack " + s.listen + "; they list it too, or every site on it hands back"
                                                   : "; " + s.managed_victims + (s.managed_victims.find(',') == std::string::npos ? " is a managed site, which takes" : " are managed sites, which take") +
                                                         " one address of its own per kind and cannot list it, so the address closes only when every site on it hands back"),
                                   s.joinable ? "the sites still without " + s.listen + " list it too: " + victims + ", each " + listed + ". Or: " + all_ways : all_ways});
                    continue;
                }
                // With no site cut off it is a note on what a site added later would meet, info (the owner,
                // 2026-11-04, the alpha.124 report): the site cut off then gets its warning, and this one too.
                out.push_back({"listen_family_split", count ? "warning" : "info", name,
                               name + " listens on " + s.listen + " of its own, " +
                                   (whole        ? "which takes every IPv4 connection of port " + p
                                    : s.v6       ? one_address6 + ", which takes every IPv6 connection of port " + p + " from outside"
                                    : s.specific ? one_address + ", which takes every IPv4 connection of port " + p + " from outside"
                                                 : "beside which [::]:" + p + " is opened IPv6-only (no SO_REUSEPORT)") +
                                   // With other sites on the address, this one handed back alone loses that family
                                   // while they keep the socket (the alpha.126 report): every site, in one go.
                                   ": " + cut + ". " +
                                   (alone ? "Give it the server's addresses (" + hand_back(*site) + "), "
                                          : "Give every site on " + s.listen + " the server's addresses in one go (" + name + " shares it with " + sharers +
                                                "; a site handed back alone answers over " + other + " only until the last leaves), ") +
                                   (whole ? "a specific address of this host, " : "") +
                                   (s.specific && s.joinable && count ? "have the sites cut off list " + s.listen + " too, " : "") + "or keep a family out with an access rule",
                               // With no site cut off, what a site added later does comes first (the alpha.125 report:
                               // the note never said it).
                               count ? all_ways + (s.specific && s.joinable ? ". Or the sites cut off list it too: " + victims + ", each " + listed : std::string())
                                     : "A site added later on port " + p + " lists " + s.listen + " too, which shares its socket: " + listed +
                                           " (a managed site cannot: it takes one address of its own per kind). Or: " + all_ways});
            }
    if (!cfg.ipv6_note.empty()) out.push_back({"ipv6_unavailable", "info", "", cfg.ipv6_note});
    // What check_redirects noted (docs/redirects.md 8): chains, a soft 404, a rule answering before a
    // protection, a rule over certificate validation.
    for (const auto& site : cfg.sites)
        for (const auto& [code, text] : site.redirect_notes)
            out.push_back({code, code == "redirect_skips_validation" ? "info" : "warning", site.server_names.front(), text});
    // What check_rewrites noted (docs/design-rewrite.md 7): a pattern that takes every path, a prefix
    // rule behind a pattern, a rule whose one result the site answers 404, a rule over certificate
    // validation, a repeat engines read differently, the one-pass bound on a server with long heads; a
    // no_file rule a redirect covers, one a catch-all of its kind leaves unasked, and no_file rules on a
    // site where nothing looks for a file. A rule that does nothing, or not what it says, is a warning.
    for (const auto& site : cfg.sites)
        for (const auto& [code, text] : site.rewrite_notes) {
            const bool warning = code == "rewrite_result_refused" || code == "rewrite_one_answer" || code == "rewrite_never_asked" || code == "rewrite_no_lookup";
            out.push_back({code, warning ? "warning" : "info", site.server_names.front(), text});
        }
    // What parse_response_headers noted (docs/headers.md 7): a CSP set over an application's own,
    // X-XSS-Protection turned on.
    for (const auto& site : cfg.sites)
        for (const auto& [code, text] : site.header_notes) out.push_back({code, "warning", site.server_names.front(), text});
    // What the next start refuses below the log directory (docs/configuration.md 8c), said at load: -t, the
    // reload's error-log lines, health. A symbolic link on the way (log_path_link, the alpha.128 addendum, S3),
    // one notice per link naming who logs behind it; anything else the start's walk refuses (a FIFO, a hard
    // link, a file of another account, a directory it does not make: log_path_refused, the alpha.129 report,
    // P2), read through the same walk without changing anything. A reload keeps a log it has open (S1), so
    // both say "the next start". The log directory itself a link is the system's layout, followed.
#ifndef _WIN32
    {
        const std::string dir = log_directory(cfg);
        LogPlacement where{dir, -1, -1};
        {
            unsigned uid = 0, gid = 0;
            if (!cfg.user.empty() && system_facts().user(cfg.user, uid, gid)) where.uid = static_cast<long>(uid);
        }
        struct Link {
            std::string path, target;
            bool directory = false;  // a directory on the way for some log, not the log itself
            std::vector<std::string> who;
            bool fatal = false;      // one of the server's own files behind it: the start is refused
        };
        std::vector<Link> links;
        auto look = [&](const std::string& log, const std::string& who, bool fatal) {
            if (log.empty() || log == "stderr" || log == "off" || !below_log_dir(dir, log)) return;
            std::string path = dir;
            std::string_view rest = std::string_view(log).substr(dir.size() + 1);
            while (!rest.empty()) {
                const std::size_t slash = rest.find('/');
                path += "/" + std::string(rest.substr(0, slash));
                rest = slash == std::string_view::npos ? std::string_view() : rest.substr(slash + 1);
                struct stat st {};
                if (::lstat(path.c_str(), &st) != 0) break;  // not there: the probe below says whether the start makes it
                if (!S_ISLNK(st.st_mode)) continue;
                auto it = std::find_if(links.begin(), links.end(), [&](const Link& l) { return l.path == path; });
                if (it == links.end()) {
                    char buf[4096];
                    const ssize_t n = ::readlink(path.c_str(), buf, sizeof buf - 1);
                    links.push_back({path, n > 0 ? std::string(buf, static_cast<std::size_t>(n)) : std::string(), false, {}, false});
                    it = links.end() - 1;
                }
                it->directory = it->directory || !rest.empty();
                if (std::find(it->who.begin(), it->who.end(), who) == it->who.end()) it->who.push_back(who);
                it->fatal = it->fatal || fatal;
                return;
            }
            // No link on the way: the start's own walk, read-only, its fix apart (the alpha.130 report, F3a).
            std::string fix;
            if (const std::string why = probe_below_log_dir(where, log, &fix); !why.empty())
                out.push_back({"log_path_refused", "warning", fatal ? std::string() : who,
                               (fatal ? "the next start is refused: " : "the next start sets " + who + " aside (a reload keeps a log it has open): ") +
                                   std::string("cannot open ") + (fatal ? who + "'s log: " : "its access log: ") + why,
                               std::move(fix)});
        };
        look(cfg.log.access, "[log] access", true);
        look(cfg.log.error, "[log] error", true);
        look(cfg.control.audit, "[control] audit", true);
        for (const auto& site : cfg.sites)
            if (!site.server_names.empty() && site.access_log != cfg.log.access) look(site.access_log, site.server_names.front(), false);  // a main-file site too: set aside alone
        for (const Link& l : links) {
            std::string names;
            for (const auto& w : l.who) names += (names.empty() ? "" : ", ") + w;
            const std::string what = l.fatal ? "the next start is refused (" + names + " behind it)"
                                             : (l.who.size() == 1 ? "the site logging there (" + names + ") is set aside at the next start"
                                                                  : "the " + std::to_string(l.who.size()) + " sites logging there (" + names + ") are set aside at the next start") +
                                                   std::string(" (a reload keeps a log it has open; one it would open there sets its site aside)");
            // One site behind it: the notice is that site's (F3b), as log_path_refused is.
            out.push_back({"log_path_link", "warning", !l.fatal && l.who.size() == 1 ? l.who.front() : std::string(),
                           l.path + " is a symbolic link" + (l.target.empty() ? "" : " (to " + l.target + ")") + ": below the log directory " + dir +
                               " agensio never follows one, so " + what,
                           l.directory ? "make it a directory again (move the link aside, mkdir it, move the files back); for logs on another disk, link or mount the "
                                         "log directory itself, which is followed"
                                       : "remove the link: the start creates the log as a regular file there, and so does the next reopen (logs_reopen) of a log "
                                         "already open; or put the regular file back in its place"});
        }
    }
#endif
    return out;
}

// What a WordPress site's public pages and login page need below /wp-admin, kept open under a
// rule on /wp-admin alone (an address rule or a password; rules.admin is the former), a rule the
// site names for one of these paths winning. admin-ajax.php: the front end calls it (search,
// carts, comment forms). css/, js/, images/: wp-login.php's own files (login.css, forms.css,
// user-profile.js, the password meter, the logo; wp-includes/script-loader.php), served as files
// only, nothing runs there. load-styles.php and load-scripts.php (the alpha.58 report's finding 5):
// the login page's styles and scripts concatenated (script_concat_settings on login_init), without
// which the login page is unstyled or asks for the password; two core scripts WordPress keeps
// public, which load no plugin, no database and no login and print only core files named in the
// query. Exact, so a path-info form (/wp-admin/load-styles.php/x) stays /wp-admin's.
constexpr PathRule kWordPressOpenings[] = {
    {"/wp-admin/admin-ajax.php", true, true}, {"/wp-admin/load-styles.php", true, true}, {"/wp-admin/load-scripts.php", true, true},
    {"/wp-admin/css", false, true},           {"/wp-admin/js", false, true},             {"/wp-admin/images", false, true},
};

std::vector<PathRule> wordpress_openings(const std::vector<PathRule>& rules) {
    std::vector<PathRule> out;
    if (std::any_of(rules.begin(), rules.end(), [](const PathRule& r) { return !r.exact && r.path == "/" && !r.open; })) return out;  // the whole site
    for (const PathRule& o : kWordPressOpenings) {
        // The rule over the opening, the longest: /wp-admin's own, or one that decides nearer to it and stays.
        const PathRule* over = nullptr;
        for (const PathRule& r : rules) {
            const bool covers = access::iequal_prefix(o.path, r.path) &&
                                (r.exact ? o.exact && r.path.size() == o.path.size() : r.path == "/" || r.path.size() == o.path.size() || o.path[r.path.size()] == '/');
            if (covers && (!over || r.path.size() > over->path.size() || (r.exact && !over->exact))) over = &r;
        }
        if (over && !over->exact && !over->open && over->path.size() == 9) out.push_back(o);  // 9: "/wp-admin", the one prefix of that length it covers
    }
    return out;
}

void finalize_site(SiteConfig& site) {
    if (!site.server_names.empty()) site.tls_fields.site = site.server_names.front();  // what its answers note names it by
    bool has_root_prefix = false;
    for (const auto& loc : site.locations)
        if (!loc.exact && loc.path == "/") has_root_prefix = true;
    if (!has_root_prefix) {
        LocationConfig loc;
        loc.path = "/";
        loc.root = site.root;
        loc.index = site.index;
        loc.try_files = site.try_files;
        loc.hidden_files = site.hidden_files;
        loc.symlinks_deny = site.symlinks_deny;
        site.locations.push_back(std::move(loc));
    }
    // Every location gets an id no other location of this process ever had: the cache
    // keys entries by it, so a reload never confuses two configurations.
    static std::atomic<std::uint64_t> next_id{1};
    for (auto& loc : site.locations)
        if (loc.id == 0) loc.id = next_id.fetch_add(1, std::memory_order_relaxed);
    // Certificate validation over the plain HTTP the site redirects (docs/redirects.md 1): the
    // site's files there and nothing else, whatever its locations would run (the alpha.76 report:
    // a front controller set a session cookie over plain HTTP, a proxied application answered).
    if (site.http_redirect) {
        LocationConfig& v = site.validation;
        v.path = "/.well-known/";
        v.root = proxy_app(site.app) ? std::string() : site.root;  // an empty root answers 404
        v.try_files = {TryStep{TryStep::Kind::uri, {}, 0}, TryStep{TryStep::Kind::status, {}, 404}};
        v.symlinks_deny = site.symlinks_deny;
        v.origin = "http";
        if (v.id == 0) v.id = next_id.fetch_add(1, std::memory_order_relaxed);
    }
    // What a queue's 503 says in Retry-After: the location's queue_wait in whole seconds, rounded up,
    // since after it every request that waited has left the queue. Set here, for every location
    // that has a queue, whatever table its limits came from: until 0.1.0-alpha.144 the table's
    // parser set it, so a location without one (a proxy with `upstream` alone) sent none, a CGI
    // location said 1 whatever its queue_wait (the alpha.143 report, N3), and 1.5 s said 1.
    for (auto& loc : site.locations) {
        UpstreamConfig* u = loc.kind == HandlerKind::fastcgi ? &loc.fastcgi
                        : loc.kind == HandlerKind::proxy ? &loc.proxy
                        : loc.kind == HandlerKind::cgi   ? &loc.cgi
                                                         : nullptr;
        if (!u) continue;
        const auto ms = u->options.queue_wait.count();
        u->retry_after = std::to_string(ms <= 1000 ? 1 : (ms + 999) / 1000);
    }
    // An https origin's kept connections are pooled with the location's TLS policy, so one
    // opened under one policy never serves a location with another (2026-10-09, the
    // cookbook's finding). Length-prefixed: no two policies spell the same key.
    for (auto& loc : site.locations) {
        if (loc.kind != HandlerKind::proxy) continue;
        const TlsClientConfig& tc = loc.proxy.tls;
        auto pool_of = [&](UpstreamAddress& a) {
            if (a.tls)
                a.pool = a.key + (tc.verify ? "|v|" : "|n|") + std::to_string(tc.ca_file.size()) + ":" + tc.ca_file + "|" + tc.server_name;
        };
        pool_of(loc.proxy.address);
        for (auto& a : loc.proxy.addresses) pool_of(a);
    }
    // [[site.access]]: with /wp-admin alone restricted (not the whole site), what the public
    // site and the login page still need below it stays open to anyone (kWordPressOpenings).
    if (site.app == "wordpress" && !site.access.empty()) {
        std::vector<PathRule> rules;
        for (const auto& r : site.access) rules.push_back({r.path, r.exact, r.any && r.path != "/"});  // a rule on "/" is the whole site, whoever it admits
        std::vector<AccessRule> add;
        for (const PathRule& o : wordpress_openings(rules)) {
            AccessRule open;
            open.path = o.path;
            open.exact = o.exact;
            open.any = true;
            open.allow_text = {"any"};
            open.origin = "preset:wordpress";
            add.push_back(std::move(open));
        }
        for (auto& r : add) site.access.push_back(std::move(r));
    }
    std::stable_sort(site.access.begin(), site.access.end(), [](const AccessRule& a, const AccessRule& b) {
        if (a.path.size() != b.path.size()) return a.path.size() > b.path.size();
        return a.exact && !b.exact;
    });
    refuse::index(site.refuse);
    site.access_first = {};
    for (const auto& r : site.access) {
        if (!r.exact && r.path == "/") site.access_first.fill(~std::uint64_t{0});
        else access::mark_first(site.access_first, access::first_byte(r.path));
    }
    // [[site.auth]]: the same openings below a protected /wp-admin as for the access rules
    // (admin-ajax.php for the public front end, the login page's own files), a rule the site
    // names for one of these paths winning; credentials pass to PHP (WordPress's loopback calls
    // carry them) and are stripped before any other application; longest path first.
    if (site.app == "wordpress" && !site.auth.empty()) {
        std::vector<PathRule> rules;
        for (const auto& r : site.auth) rules.push_back({r.path, r.exact, r.open});
        std::vector<AuthRule> add;
        for (const PathRule& o : wordpress_openings(rules)) {
            AuthRule open;
            open.path = o.path;
            open.exact = o.exact;
            open.open = true;
            open.origin = "preset:wordpress";
            add.push_back(std::move(open));
        }
        for (auto& r : add) site.auth.push_back(std::move(r));
    }
    bool runs_php = false;
    for (const auto& loc : site.locations) runs_php = runs_php || loc.kind == HandlerKind::fastcgi;
    for (auto& r : site.auth)
        if (r.credentials == AuthRule::Credentials::preset) r.credentials = runs_php ? AuthRule::Credentials::pass : AuthRule::Credentials::strip;
    std::stable_sort(site.auth.begin(), site.auth.end(), [](const AuthRule& a, const AuthRule& b) {
        if (a.path.size() != b.path.size()) return a.path.size() > b.path.size();
        return a.exact && !b.exact;
    });
    site.auth_first = {};
    for (const auto& r : site.auth) {
        if (!r.exact && r.path == "/") site.auth_first.fill(~std::uint64_t{0});
        else access::mark_first(site.auth_first, access::first_byte(r.path));
    }
    site.exact_rules = std::any_of(site.access.begin(), site.access.end(), [](const AccessRule& r) { return r.exact && !r.any; }) ||
                       std::any_of(site.auth.begin(), site.auth.end(), [](const AuthRule& r) { return r.exact && !r.open; });
    site.cgi_locations = std::any_of(site.locations.begin(), site.locations.end(), [](const LocationConfig& l) { return l.kind == HandlerKind::cgi; });
    // An exact .php location decides its script's path-info form too (2026-10-22): FastCGI cuts a
    // path at its first ".php/" (script_split::php_end), so "/x.php/rest" names the script "/x.php"
    // whichever location runs it. Before, an exact deny held only for its literal path, and the .php
    // suffix location ran the script it refused (/wp-content/db.php/x).
    for (auto& l : site.locations)
        l.script_exact = l.exact && l.path.ends_with(".php") && l.path.find(".php/") == std::string::npos;
    // Exact matches first, then suffixes, then prefixes; within a kind the longest first.
    auto rank = [](const LocationConfig& l) { return l.exact ? 0 : l.suffix ? 1 : 2; };
    std::stable_sort(site.locations.begin(), site.locations.end(),
                     [&](const LocationConfig& a, const LocationConfig& b) {
                         if (rank(a) != rank(b)) return rank(a) < rank(b);
                         return a.path.size() > b.path.size();
                     });
}

// ---- The file cache across a reload (CacheCarry, config.hpp) ----

namespace {

// Whether `a` (loaded) serves the same files the same way as `b` (running): the facts an entry of the
// static handler bakes in at fill (handlers/static.cpp serve_location, fill_entry, copies_wanted).
// `what` names the first difference. Only static locations have entries.
bool serving_same(const LocationConfig& a, const SiteConfig& sa, const LocationConfig& b, const SiteConfig& sb, std::string& what) {
    if (a.kind != HandlerKind::static_ || b.kind != HandlerKind::static_ || a.handler != b.handler) return what = "handler", false;
    if (a.root != b.root) return what = "root", false;
    if (a.alias != b.alias) return what = "alias", false;
    if (a.index != b.index) return what = "index", false;
    if (a.try_files.size() != b.try_files.size()) return what = "try_files", false;
    for (std::size_t i = 0; i < a.try_files.size(); ++i) {
        const TryStep& x = a.try_files[i];
        const TryStep& y = b.try_files[i];
        if (x.kind != y.kind || x.target != y.target || x.status != y.status) return what = "try_files", false;
    }
    if (a.symlinks_deny != b.symlinks_deny) return what = "symlinks", false;
    // The content types the entry's Content-Type came from: the site's and root's tables merged.
    const bool am = a.mime_types && !a.mime_types->empty(), bm = b.mime_types && !b.mime_types->empty();
    if (am != bm) return what = "mime_types", false;
    if (am) {
        auto same_table = [](const std::map<std::string, MimeType, std::less<>>& x, const std::map<std::string, MimeType, std::less<>>& y) {
            if (x.size() != y.size()) return false;
            for (auto i = x.begin(), j = y.begin(); i != x.end(); ++i, ++j)
                if (i->first != j->first || i->second.type != j->second.type || i->second.encoding != j->second.encoding) return false;
            return true;
        };
        if (!same_table(a.mime_types->endings, b.mime_types->endings) || !same_table(a.mime_types->paths, b.mime_types->paths))
            return what = "mime_types", false;
    }
    // The copies and the Vary line follow the site's compression (copies_wanted, offered): on, the
    // size floor, the types added, the paths left out and the codings it offers.
    const CompressionConfig& ca = sa.compression;
    const CompressionConfig& cb = sb.compression;
    if (ca.enabled != cb.enabled || ca.min_size != cb.min_size || ca.extra_types != cb.extra_types || ca.exclude_paths != cb.exclude_paths || ca.codings_written != cb.codings_written ||
        sa.codings.mask != sb.codings.mask || sa.codings.order != sb.codings.order)
        return what = "response_compression", false;
    return true;
}

bool same_names(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    if (a.size() != b.size()) return false;
    std::vector<std::string> x = a, y = b;
    std::sort(x.begin(), x.end());
    std::sort(y.begin(), y.end());
    return x == y;
}

}  // namespace

std::string CacheCarry::words() const {
    if (sites_kept == 0 && started_over.empty() && sites_new == 0) return {};
    std::string out = "cache kept across the reload for " + std::to_string(sites_kept) + " site(s), " + std::to_string(locations_kept) +
                      " location(s)";
    if (!started_over.empty()) {
        out += "; started over where the serving changed:";
        for (std::size_t i = 0; i < started_over.size(); ++i)
            out += (i ? ", " : " ") + started_over[i].first + " (" + started_over[i].second + ")";
    }
    if (sites_new) out += "; " + std::to_string(sites_new) + " new site(s)";
    return out;
}

CacheCarry carry_cache_scopes(Config& fresh, const Config& running) {
    CacheCarry c;
    std::vector<const SiteConfig*> taken;  // a running site lends its ids to one loaded site at most
    for (SiteConfig& site : fresh.sites) {
        if (site.carried) {  // copied whole from the running configuration, ids included
            ++c.sites_kept;
            c.locations_kept += site.locations.size();
            continue;
        }
        const SiteConfig* r = nullptr;
        std::size_t candidates = 0;
        for (const SiteConfig& x : running.sites) {
            if (std::find(taken.begin(), taken.end(), &x) != taken.end() || !same_names(x.server_names, site.server_names)) continue;
            ++candidates;
            if (!r || x.listen == site.listen) r = &x;
        }
        if (candidates > 1 && r->listen != site.listen) r = nullptr;  // two running sites with these names and neither on its addresses
        if (!r) {
            ++c.sites_new;
            continue;
        }
        taken.push_back(r);
        std::size_t kept = 0, total = 0;
        std::string changed;
        for (LocationConfig& loc : site.locations) {
            if (loc.kind != HandlerKind::static_ || loc.handler == "deny") continue;  // no entries: nothing to keep
            ++total;
            const LocationConfig* rl = nullptr;
            for (const LocationConfig& x : r->locations)
                if (x.path == loc.path && x.exact == loc.exact && x.suffix == loc.suffix && x.script_dir == loc.script_dir) rl = &x;
            std::string what;
            if (!rl) what = "new";
            else if (serving_same(loc, site, *rl, *r, what)) {
                loc.id = rl->id;
                ++kept;
                continue;
            }
            if (changed.empty()) changed = loc.path + ": " + what;
        }
        if (site.http_redirect && r->http_redirect && site.validation.root == r->validation.root) site.validation.id = r->validation.id;
        c.locations_kept += kept;
        if (kept == total) ++c.sites_kept;
        else c.started_over.emplace_back(site.server_names.front(), changed);
    }
    return c;
}

std::vector<std::uint64_t> cache_scopes(const Config& cfg) {
    std::vector<std::uint64_t> ids;
    for (const SiteConfig& site : cfg.sites) {
        for (const LocationConfig& loc : site.locations) ids.push_back(loc.id);
        if (site.validation.id) ids.push_back(site.validation.id);
    }
    std::sort(ids.begin(), ids.end());
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    return ids;
}

std::string auth_users_problem(const std::string& path, const Config& cfg) {
#ifdef AGENSIO_HAS_AUTH
    Config probe;  // a scratch configuration: the loader's checks without its cache of files read
    probe.config_path = cfg.config_path;
    try {
        (void)load_auth_users(path, probe, "users");
    } catch (const std::exception& e) {
        std::string why = e.what();
        if (why.starts_with("users.users: ")) why.erase(0, 13);
        else if (why.starts_with("users: ")) why.erase(0, 7);
        return why;
    }
#else
    (void)path;
    (void)cfg;
#endif
    return "";
}

// The first conflict between two sites, the earlier one first: what a host cannot serve at once
// (docs/design-site-operations.md 26). The messages are the ones the loader gave when any of
// these failed the load; the duplicate names and catch-alls were accepted before, the first site
// silently winning (the cookbook's finding, 2026-10-09).
std::optional<SiteConflict> first_site_conflict(const Config& cfg) {
    const auto& sites = cfg.sites;
    // Every address a site listens on and whether it is TLS there: its own, then a TLS site's
    // plain ones (http, docs/redirects.md 2), which meet the other sites on that address as a plain
    // site does.
    struct Address {
        const std::string* text;
        bool tls;
        bool from_http;
    };
    std::vector<std::vector<Address>> at(sites.size());
    for (std::size_t i = 0; i < sites.size(); ++i) {
        for (const auto& a : sites[i].listen) at[i].push_back({&a, sites[i].tls.has_value(), false});
        for (const auto& a : sites[i].http_listen) at[i].push_back({&a, false, true});
    }
    auto from_http = [&](std::size_t i, const Address& a) {
        return a.from_http ? " (the plain HTTP of " + sites[i].server_names.front() + "'s TLS site, its http key: http = \"off\" removes it)" : std::string();
    };
    // A listener speaks one set of protocols: every site on an address must name the same (on a
    // plain address only h2c is spoken).
    for (std::size_t i = 0; i < sites.size(); ++i)
        for (std::size_t j = 0; j < i; ++j)
            for (const Address& a : at[i])
                for (const Address& b : at[j])
                    if (*a.text == *b.text && a.tls == b.tls && (a.tls ? sites[i].protocols != sites[j].protocols : sites[i].h2c != sites[j].h2c))
                        return SiteConflict{j, i, "sites " + sites[j].server_names.front() + " and " + sites[i].server_names.front() + " share " + *a.text +
                                                      " but list different protocols; sites on one address must agree"};
    // Sites sharing a listen address must agree on TLS on/off.
    for (std::size_t i = 0; i < sites.size(); ++i)
        for (std::size_t j = 0; j < i; ++j)
            for (const Address& a : at[i])
                for (const Address& b : at[j])
                    if (*a.text == *b.text && a.tls != b.tls)
                        return SiteConflict{j, i, "listen address " + *a.text + " is used by both a TLS and a plain site" + from_http(j, b) + from_http(i, a)};
    // A name answers on an address for one site, and an address has one catch-all.
    auto catch_all = [](const SiteConfig& x) {
        return x.is_default || std::find(x.server_names.begin(), x.server_names.end(), "*") != x.server_names.end();
    };
    for (std::size_t i = 0; i < sites.size(); ++i)
        for (std::size_t j = 0; j < i; ++j)
            for (const Address& a : at[i]) {
                const auto b = std::find_if(at[j].begin(), at[j].end(), [&](const Address& x) { return *x.text == *a.text; });
                if (b == at[j].end()) continue;
                const std::string la = *a.text;
                const std::string why = from_http(j, *b) + from_http(i, a);
                for (const auto& n : sites[i].server_names)
                    if (n != "*" && std::find(sites[j].server_names.begin(), sites[j].server_names.end(), n) != sites[j].server_names.end())
                        return SiteConflict{j, i, n + " on " + display_listen(la) + " is claimed by two sites (" + fs::path(sites[j].source).filename().string() +
                                                      " and " + fs::path(sites[i].source).filename().string() + "); a name answers for one site on an address" + why};
                if (catch_all(sites[i]) && catch_all(sites[j]))
                    return SiteConflict{j, i, display_listen(la) + " has two catch-all sites (" + sites[j].server_names.front() + " in " +
                                                  fs::path(sites[j].source).filename().string() + ", " + sites[i].server_names.front() + " in " +
                                                  fs::path(sites[i].source).filename().string() + "); an address has one" + why};
            }
    // access_log_keep_days deletes the rotated files of the site's log (0.1.0-alpha.128): a file another
    // site writes too would lose that site's lines with them.
    for (std::size_t i = 0; i < sites.size(); ++i)
        for (std::size_t j = 0; j < i; ++j)
            if (!sites[i].access_log.empty() && sites[i].access_log == sites[j].access_log && (sites[i].access_log_keep_days || sites[j].access_log_keep_days))
                return SiteConflict{j, i, "sites " + sites[j].server_names.front() + " and " + sites[i].server_names.front() + " write one access log, " +
                                              sites[i].access_log + ", and access_log_keep_days deletes its rotated files: a site that keeps fewer days needs a file of its own"};
    // A pool per site (docs/design-php-versions.md 3): its sizes and version are its own. Sites of
    // different users never share a socket, whatever they say; two of one account whose domains give
    // the same 8 hex digits (a chance of one in 66,000 for 360 sites of one account) would share a pool's name.
    for (std::size_t i = 0; i < sites.size(); ++i)
        for (std::size_t j = 0; j < i; ++j) {
            const SiteConfig& a = sites[j];
            const SiteConfig& b = sites[i];
            if (a.user.empty() || b.user.empty()) continue;
            const std::string pair = a.server_names.front() + " and " + b.server_names.front();
            if (a.user != b.user) {
                if (a.php.configured && b.php.configured && a.php.address.key == b.php.address.key)
                    return SiteConflict{j, i, pair + " have different users but the same php socket " + a.php.address.key};
                continue;
            }
            if (a.pool.generated && b.pool.generated && a.pool.name == b.pool.name)
                return SiteConflict{j, i, pair + " would share the php-fpm pool name " + a.pool.name + "; give one of them another account"};
        }
    // The FastCGI pool is per upstream address (and worker), so every location on the same
    // socket must agree on the pool bounds; the first definition wins, a conflict is an error.
    struct PoolBounds {
        const FcgiOptions* opts;
        std::string where;
        std::size_t site;
    };
    std::map<std::string, PoolBounds> pools;
    for (std::size_t si = 0; si < sites.size(); ++si)
        for (const auto& loc : sites[si].locations) {
            if (loc.kind == HandlerKind::static_) continue;
            const UpstreamConfig& up = loc.kind == HandlerKind::fastcgi ? loc.fastcgi
                                       : loc.kind == HandlerKind::cgi   ? loc.cgi
                                                                        : loc.proxy;
            const FcgiOptions& o = up.options;
            const std::string where = sites[si].server_names.front() + " location '" + loc.path + "'";
            std::vector<std::string> keys;
            if (loc.kind != HandlerKind::proxy) keys.push_back(up.address.key);
            else for (const auto& a : up.addresses) keys.push_back(a.key);
            for (const auto& key : keys) {
                auto it = pools.find(key);
                if (it == pools.end()) {
                    pools.emplace(key, PoolBounds{&o, where, si});
                    continue;
                }
                const FcgiOptions& f = *it->second.opts;
                if (o.max_connections != f.max_connections || o.queue_depth != f.queue_depth || o.queue_wait != f.queue_wait ||
                    o.priority_reserve != f.priority_reserve || o.max_idle != f.max_idle || o.keep_conn != f.keep_conn || o.idle_timeout != f.idle_timeout ||
                    o.shared_pool != f.shared_pool)
                    return SiteConflict{it->second.site, si,
                                        where + ": pool limits (max_connections, queue_depth, queue_wait, priority_reserve, "
                                                "max_idle, idle_timeout, keep_conn, pool) for upstream " +
                                            key + " differ from " + it->second.where +
                                            "; the pool is per upstream, set them once (site-level php = {...} or proxy = {...})"};
            }
        }
    return std::nullopt;
}

namespace {

// What a site file set aside for its own error still claims (the alpha.62 report, finding 1):
// each [[site]]'s names and addresses, read as parse_site reads them, so that at start another
// file does not take them over without the broken file's rules. A site whose names cannot be
// read claims nothing.
struct SiteClaim {
    std::vector<std::string> names, listen;
    bool catch_all = false;
};

SiteClaim claim_of(const toml::table& t) {
    SiteClaim c;
    auto strings = [](const toml::node_view<const toml::node>& n) {
        std::vector<std::string> out;
        if (auto v = n.value<std::string>()) out.push_back(*v);
        else if (const auto* a = n.as_array())
            for (const auto& e : *a)
                if (auto v = e.value<std::string>()) out.push_back(*v);
        return out;
    };
    for (auto& n : strings(t["server_name"])) c.names.push_back(to_lower(n));
    if (c.names.empty()) c.names.push_back("*");
    for (auto& l : strings(t["listen"])) {
        try {
            c.listen.push_back(normalise_listen(l));
        } catch (const std::exception&) {
        }
    }
    // A TLS site's plain addresses (http, docs/redirects.md 2): named, or port 80 beside its 443.
    if (t.contains("tls") && t["http"].value<std::string>().value_or("") != "off") {
        const std::size_t own = c.listen.size();
        if (const toml::table* ht = t["http"].as_table()) {
            for (auto& l : strings((*ht)["listen"])) {
                try {
                    c.listen.push_back(normalise_listen(l));
                } catch (const std::exception&) {
                }
            }
        } else {
            for (std::size_t i = 0; i < own; ++i)
                if (c.listen[i].ends_with(":443")) c.listen.push_back(c.listen[i].substr(0, c.listen[i].size() - 3) + "80");
        }
    }
    c.catch_all = t["default"].value_or(false) || std::find(c.names.begin(), c.names.end(), "*") != c.names.end();
    return c;
}

std::vector<SiteClaim> claims_of(const toml::table& file) {
    std::vector<SiteClaim> out;
    if (const auto* sites = file["site"].as_array())
        for (const auto& e : *sites)
            if (const auto* t = e.as_table()) out.push_back(claim_of(*t));
    return out;
}

// The same from a file that is not TOML: the server_name, listen, default, tls and http lines
// directly under each [[site]] header, each parsed alone (an array may span up to 32 lines).
std::vector<SiteClaim> claims_of_text(std::string_view text, bool& names_unread) {
    std::vector<SiteClaim> out;
    toml::table head;
    bool in_head = false, unreadable = false;
    auto flush = [&] {
        if (in_head && !unreadable) out.push_back(claim_of(head));
        if (in_head && unreadable) names_unread = true;
        head = toml::table{};
        in_head = unreadable = false;
    };
    auto depth_of = [](std::string_view l) {  // [ minus ] outside quoted strings
        int d = 0;
        char quote = 0;
        for (std::size_t i = 0; i < l.size(); ++i) {
            const char c = l[i];
            if (quote) {
                if (c == '\\' && quote == '"') ++i;
                else if (c == quote) quote = 0;
            } else if (c == '"' || c == '\'') quote = c;
            else if (c == '#') break;
            else if (c == '[') ++d;
            else if (c == ']') --d;
        }
        return d;
    };
    std::string chunk, key;
    int depth = 0, lines = 0;
    auto take = [&] {
        try {
            const toml::table one = toml::parse(chunk);
            for (const auto& [k, v] : one) head.insert_or_assign(k, v);
        } catch (const std::exception&) {
            if (key == "server_name") unreadable = true;
        }
        chunk.clear();
    };
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view line = text.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        pos = nl == std::string_view::npos ? text.size() : nl + 1;
        if (!chunk.empty()) {  // an array spanning lines
            chunk.append("\n").append(line);
            depth += depth_of(line);
            if (depth <= 0) take();
            else if (++lines > 32) {
                if (key == "server_name") unreadable = true;
                chunk.clear();
            }
            continue;
        }
        const std::string_view t = line.substr(std::min(line.size(), line.find_first_not_of(" \t")));
        if (t.starts_with("[[site]]")) {
            flush();
            in_head = true;
            continue;
        }
        if (t.starts_with("[")) {
            flush();
            continue;
        }
        if (!in_head) continue;
        const std::size_t eq = t.find('=');
        if (eq == std::string_view::npos) continue;
        std::string_view k = t.substr(0, eq);
        while (!k.empty() && (k.back() == ' ' || k.back() == '\t')) k.remove_suffix(1);
        if (k != "server_name" && k != "listen" && k != "default" && k != "tls" && k != "http") continue;
        key = std::string(k);
        chunk = std::string(t);
        depth = depth_of(t);
        lines = 0;
        if (depth <= 0) take();
    }
    if (!chunk.empty() && key == "server_name") unreadable = true;
    flush();
    return out;
}

}  // namespace

bool read_site_file(const fs::path& file, std::string& text) {
    if (read_regular_file(file.string(), kSiteFileMax + 1, text) && text.size() <= kSiteFileMax) return true;
    text.clear();
    return false;
}

std::vector<std::string> claimed_names(const std::string& file) {
    std::string text;
    (void)read_site_file(file, text);
    std::vector<SiteClaim> claims;
    try {
        claims = claims_of(toml::parse(text));
    } catch (const std::exception&) {
        bool unread = false;
        claims = claims_of_text(text, unread);
    }
    std::vector<std::string> out;
    for (const auto& c : claims)
        for (const auto& n : c.names) out.push_back(n);
    return out;
}

// How firmly a file holds its names in a conflict (design section 26): served and unchanged (or
// carried) 2, served but edited 1, new 0. Served means by the running configuration on a reload,
// and at a start by the record of the last start or reload (Config::served_before, the alpha.63
// report's finding 1: a restart decided by load order alone could give a name to another file).
// Unchanged means the text the served sites came from (SiteConfig::source_digest).
static int file_rank(const Config& cfg, const Config* running, const std::string& file) {
    const auto now = cfg.file_digests.find(file);
    if (running) {
        const auto r = std::find_if(running->sites.begin(), running->sites.end(), [&](const SiteConfig& x) { return x.source == file; });
        if (r == running->sites.end()) return 0;
        if (const auto* h = cfg.held(file); h && h->carried) return 2;
        return now != cfg.file_digests.end() && now->second == r->source_digest ? 2 : 1;
    }
    const auto before = cfg.served_before.find(file);
    if (before == cfg.served_before.end()) return 0;
    return now != cfg.file_digests.end() && now->second == before->second ? 2 : 1;
}

void set_aside_until_clean(Config& cfg, const Config* running,
                           const std::function<std::optional<SiteConflict>(const Config&)>& find) {
    const std::string main_file = cfg.config_path.string();
    auto served = [&](const std::string& file) {  // what can be carried: the running configuration's alone
        return running && std::any_of(running->sites.begin(), running->sites.end(), [&](const SiteConfig& r) { return r.source == file; });
    };
    auto rank = [&](const std::string& file) { return file_rank(cfg, running, file); };
    std::set<std::string> carried_once;
    for (const auto& h : cfg.held_back)
        if (h.carried) carried_once.insert(h.file);
    for (std::size_t round = 0;; ++round) {
        const auto c = find(cfg);
        if (!c) break;
        const bool pair = c->second != SiteConflict::npos;
        const std::string fa = cfg.sites[c->first].source, fb = pair ? cfg.sites[c->second].source : fa;
        if ((fa == main_file && fb == main_file) || round > 4 * (cfg.sites.size() + cfg.held_back.size() + 1)) fail(c->message);
        std::string loser;
        if (fa == fb) loser = fa;
        else if (fa == main_file) loser = fb;
        else if (fb == main_file) loser = fa;
        else loser = rank(fa) > rank(fb) ? fb : rank(fb) > rank(fa) ? fa : fb;
        const std::string winner = loser == fa ? fb : fa;
        const std::string why = c->message + (winner == loser ? "" : "; " + fs::path(winner).filename().string() + " keeps its place");
        if (fa != fb && fa != main_file && fb != main_file && rank(fa) == rank(fb) && !running && !cfg.served_record_read)
            cfg.order_decided.push_back(why);  // load order decided it: a start without the record
        // A carried version with a problem of its own: the version loaded before fails too.
        const bool was_carried = std::any_of(cfg.sites.begin(), cfg.sites.end(), [&](const SiteConfig& x) { return x.source == loser && x.carried; });
        std::erase_if(cfg.sites, [&](const SiteConfig& x) { return x.source == loser; });
        const bool carry = served(loser) && carried_once.insert(loser).second;
        if (carry)
            for (const auto& site : running->sites)
                if (site.source == loser) {
                    cfg.sites.push_back(site);
                    cfg.sites.back().carried = true;
                }
        bool known = false;
        for (auto& h : cfg.held_back)
            if (h.file == loser) {
                if (was_carried) h.error += h.error.find(c->message) != std::string::npos ? "; the version loaded before breaks it too"
                                                                                           : "; the version loaded before: " + why;
                else h.error += "; then " + why;
                h.carried = carry;
                known = true;
            }
        if (!known) cfg.held_back.push_back({loser, why, carry});
    }
}

std::size_t file_digest(std::string_view text) noexcept {
    std::uint64_t h = 14695981039346656037ull;
    for (const unsigned char c : text) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return static_cast<std::size_t>(h);
}

std::string served_record_absence(const Config& cfg) {
    const std::string path = served_record(cfg).string();
    return cfg.served_record_problem.empty() ? "no record of the site files served before (" + path + ")"
                                             : "the record of the site files served before (" + path + ") could not be read: " + cfg.served_record_problem;
}

fs::path served_record(const Config& cfg) { return fs::path(cfg.state_dir) / ".server" / "served"; }  // a dot: no account name, so never a site account's <state_dir>/<user>

bool write_served_record(const Config& cfg, std::string& error) {
    const fs::path path = served_record(cfg);
    std::map<std::string, std::size_t> files;
    const std::string main_file = cfg.config_path.string();
    for (const auto& s : cfg.sites)
        if (!s.source.empty() && s.source != main_file) files.emplace(s.source, s.source_digest);
    const fs::path tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            error = "cannot write " + tmp.string();
            return false;
        }
        for (const auto& [file, digest] : files) out << digest << ' ' << file << '\n';
        if (!out.flush()) {
            error = "cannot write " + tmp.string();
            return false;
        }
    }
    std::error_code ec;
    fs::rename(tmp, path, ec);
    if (ec) {
        error = "cannot replace " + path.string() + ": " + ec.message();
        return false;
    }
    return true;
}

Config load_config(const fs::path& path, const Config* running, bool use_record, const FileText* replace) {
    Config cfg;
    if (running) {
        cfg.rewrite_sets = running->rewrite_sets;  // a list that did not change is not compiled again
        for (const auto& [rules, set] : running->rewrite_sets)  // nor a pattern a list held
            for (const rewrite::Kind& kind : set->kinds)
                for (std::size_t i = 0; i < kind.patterns.size(); ++i) cfg.path_patterns.emplace(kind.patterns[i].pattern(), kind.patterns[i]);
        for (const SiteConfig& site : running->sites)
            for (const HeaderRule& r : site.response_headers.rules)
                if (r.regex) cfg.path_patterns.emplace(r.path, r.pattern);
    }
    std::error_code ec;
    cfg.config_path = fs::absolute(path, ec);
    if (replace) cfg.folder_to_come = replace->folder.lexically_normal();
    fs::path base_dir = cfg.config_path.parent_path();

    // Said with the cause (the alpha.119 report: a file in a directory the account may not enter got
    // toml++'s "File could not be opened for reading" under -c, and the default lookup threw before).
    if (std::FILE* f = std::fopen(path.string().c_str(), "r")) {
        std::fclose(f);
    } else {
        const int err = errno;
        fail(path.string() + ": cannot be read: " + std::strerror(err) +
             (err == EACCES ? " (run as root or as a member of the file's group, or pass -c with a file you can read)" : ""));
    }
    toml::table tbl;
    try {
        tbl = toml::parse_file(path.string());
    } catch (const toml::parse_error& e) {
        std::string msg = path.string() + ":" + std::to_string(e.source().begin.line) + ":" +
                          std::to_string(e.source().begin.column) + ": " + std::string(e.description());
        fail(msg);
    }
    const toml::table& root = tbl;
    check_one_line(root, path.string());
    check_keys(root, {"top level"}, {"server", "cache", "log", "control", "site"}, path.filename().string() + " (the main file)");
    if (const auto* st = root["server"].as_table()) {
        if (st->contains("pools"))  // gone with the PHP versions (docs/design-php-versions.md 10)
            fail("server.pools is gone: each PHP version's pool directory is its own (discovered, or root's [php.runtimes.\"X.Y\"] pools = \"...\"); "
                 "php_versions lists them");
        check_keys(*st, {"[server]"}, {"acme", "http2", "http3"}, "server");
    }

    auto server = root["server"];
    if (auto w = server["workers"].value<std::int64_t>()) {
        if (*w < 0 || *w > 1024) fail("server.workers out of range");
        cfg.workers = static_cast<unsigned>(*w);
    }
    if (auto t = server["idle_timeout"].value<std::int64_t>()) {
        if (*t < 1) fail("server.idle_timeout must be at least 1 second");
        cfg.idle_timeout_s = static_cast<std::uint32_t>(*t);
    }
    if (auto m = server["max_requests_per_connection"].value<std::int64_t>()) {
        if (*m < 0) fail("server.max_requests_per_connection must not be negative");
        cfg.max_requests_per_connection = static_cast<std::uint32_t>(*m);
    }
    if (auto m = server["max_connections"].value<std::int64_t>()) {
        if (*m < 0 || *m > 16777216) fail("server.max_connections must be between 0 (from the open-file limit) and 16777216");
        cfg.max_connections = static_cast<std::uint32_t>(*m);
    }
    cfg.max_header_size = size_node(server["max_header_size"], cfg.max_header_size, "server.max_header_size");
    if (cfg.max_header_size < 1024) fail("server.max_header_size must be at least 1024");
    cfg.max_body_size = size_node(server["max_body_size"], cfg.max_body_size, "server.max_body_size");
    if (auto t = server["body_timeout"].value<std::int64_t>()) {
        if (*t < 1) fail("server.body_timeout must be at least 1 second");
        cfg.body_timeout_s = static_cast<std::uint32_t>(*t);
    }
    cfg.reuse_port = to_lower(server["reuse_port"].value_or(std::string("auto")));
    if (cfg.reuse_port != "auto" && cfg.reuse_port != "on" && cfg.reuse_port != "off")
        fail("server.reuse_port must be \"auto\", \"on\" or \"off\"");
    cfg.tcp_nodelay = server["tcp_nodelay"].value_or(true);
    cfg.sendfile = server["sendfile"].value_or(true);
    cfg.sendfile_max_chunk =
        size_node(server["sendfile_max_chunk"], cfg.sendfile_max_chunk, "server.sendfile_max_chunk");
    if (cfg.sendfile_max_chunk < 65536) fail("server.sendfile_max_chunk must be at least 64KB");
    cfg.server_header = server["server_header"].value_or(std::string("agensio"));
    if (server.as_table() && server.as_table()->contains("protocols"))
        cfg.protocols = string_list(server["protocols"], "server.protocols");
    resolve_protocols(cfg.protocols, cfg.h2, cfg.h2c, cfg.h3, cfg.hq_interop, cfg.alpn_wire, "server.protocols");
    // The addresses every site takes unless its file names its own (docs/configuration.md 1c):
    // restart-only, bound at start as root; the keys in the file open them at start whether or not a
    // site uses them yet. On a reload the running values stand and the file's go to listen_file_* for
    // restart_needed; a site file is resolved against what is bound.
    for (const char* key : {"listen_tls", "listen_plain"}) {
        if (!server.as_table() || !server.as_table()->contains(key)) continue;
        const std::string what = std::string("server.") + key;
        std::vector<std::string> list;
        for (const auto& l : string_list(server[key], what.c_str())) list.push_back(normalise_listen(l));
        if (list.empty()) fail(what + " must name at least one address: " + key + " = [\"[::]:" + (std::string(key) == "listen_tls" ? "443" : "80") + "\"]");
        (std::string(key) == "listen_tls" ? cfg.listen_tls : cfg.listen_plain) = list;
        (std::string(key) == "listen_tls" ? cfg.listen_tls_explicit : cfg.listen_plain_explicit) = true;
    }
    for (const auto& t : cfg.listen_tls)
        for (const auto& p : cfg.listen_plain)
            if (t == p) fail("server.listen_tls and server.listen_plain both name " + t + ": an address is TLS or plain, not both");
    {
        std::string note;
        const Ipv6Facts facts = ipv6_facts();
        cfg.listen_tls = resolve_default_listen(cfg.listen_tls, facts, note);
        cfg.listen_plain = resolve_default_listen(cfg.listen_plain, facts, note);
        cfg.ipv6_note = note;
    }
    cfg.listen_file_tls = cfg.listen_tls;
    cfg.listen_file_plain = cfg.listen_plain;
    cfg.listen_file_tls_explicit = cfg.listen_tls_explicit;
    cfg.listen_file_plain_explicit = cfg.listen_plain_explicit;
    if (running) {
        cfg.listen_tls = running->listen_tls;
        cfg.listen_plain = running->listen_plain;
        cfg.listen_tls_explicit = running->listen_tls_explicit;
        cfg.listen_plain_explicit = running->listen_plain_explicit;
        cfg.ipv6_note = running->ipv6_note;
    }
    if (auto h = server["http2"].as_table()) {
        for (const auto& [k, v] : *h)
            if (k != "max_concurrent_streams") fail("server.http2: unknown key \"" + std::string(k.str()) + "\"");
        if (auto n = (*h)["max_concurrent_streams"].value<std::int64_t>()) {
            if (*n < 1 || *n > 65535) fail("server.http2.max_concurrent_streams must be between 1 and 65535");
            cfg.http2.max_concurrent_streams = static_cast<std::uint32_t>(*n);
        }
    }
    if (auto h = server["http3"].as_table()) {
        for (const auto& [k, v] : *h)
            if (k != "retry" && k != "alt_svc") fail("server.http3: unknown key \"" + std::string(k.str()) + "\"");
        if (auto r = (*h)["retry"].value<std::string>()) {
            if (*r != "auto" && *r != "always" && *r != "never") fail("server.http3.retry must be \"auto\", \"always\" or \"never\"");
            cfg.http3.retry = *r;
        }
        if (auto a = (*h)["alt_svc"].value<bool>()) cfg.http3.alt_svc = *a;
        else if ((*h)["alt_svc"]) fail("server.http3.alt_svc must be true or false");
    }
    // [response_compression] (docs/design-compression.md 3): every site's defaults and the encoders'
    // tuning; a site's own table overrides what it names. Applies at a reload: each site keeps a merged
    // copy, read at routing. Paths are a site's alone, refused here with the place they go.
    if (const auto* rc = root["response_compression"].as_table()) {
        if (rc->contains("exclude_paths"))
            fail("[response_compression] exclude_paths: paths belong to one site; write them in that site's response_compression = { exclude_paths = [...] } "
                 "(docs/configuration.md 20)");
        check_keys(*rc, {"[response_compression]"}, {}, "response_compression");
        parse_compression_fields(*rc, cfg.compression, "response_compression", false);
    } else if (root.contains("response_compression")) fail("[response_compression] must be a table (docs/configuration.md 20)");
    // A list the administrator wrote names what the build must have (refused above, naming the
    // package); the default list drops a coding this binary cannot produce, so a build without
    // libbrotli offers zstd and gzip without a word.
    if (!root["response_compression"].as_table() || !root["response_compression"].as_table()->contains("codings")) {
        std::vector<std::string> built;
        for (const std::string& c : cfg.compression.codings)
            if (coding_built(c == "zstd" ? Encoding::zstd : c == "br" ? Encoding::br : Encoding::gzip)) built.push_back(c);
        cfg.compression.codings = std::move(built);
    }
    // Resolved once [addresses] is known (its sets may be named here, 2026-10-13).
    cfg.trusted_proxies_text = string_list(server["trusted_proxies"], "server.trusted_proxies");
    cfg.user = account_name(server["user"], "server.user");
    cfg.group = account_name(server["group"], "server.group");
    if (auto v = server["php_version"].value<std::string>()) {
        if (!php_version_text(*v)) fail("server.php_version must be a PHP version as major.minor (\"8.4\"), not \"" + *v + "\"");
        cfg.php_version = *v;
    } else if (server["php_version"]) {
        fail("server.php_version must be a string (\"8.4\")");
    }
    cfg.pools_run = server["pools_run"].value_or(default_pools_run());
    if (cfg.pools_run.empty() || cfg.pools_run[0] != '/') fail("server.pools_run must be an absolute path");
    cfg.state_dir = server["state_dir"].value_or(cfg.state_dir);
    if (cfg.state_dir.empty() || cfg.state_dir[0] != '/') fail("server.state_dir must be an absolute path");
    cfg.strict_users = server["strict_users"].value_or(false);
    if (auto acme = server["acme"].as_table()) {
        check_keys(*acme, {"[server] acme"}, {}, "server.acme");
        cfg.acme.enabled = true;
        cfg.acme.email = (*acme)["email"].value_or(std::string());
        if (cfg.acme.email.empty() || cfg.acme.email.find('@') == std::string::npos)
            fail("server.acme.email is required (the CA's contact address for the account)");
        cfg.acme.directory = (*acme)["directory"].value_or(cfg.acme.directory);
        if (!cfg.acme.directory.starts_with("https://")) fail("server.acme.directory must be an https:// URL");
        if (auto ca = (*acme)["ca"].value<std::string>()) {
            cfg.acme.ca_file = resolve(base_dir, *ca).string();
            if (!fs::is_regular_file(cfg.acme.ca_file)) fail("server.acme.ca: file not found: " + cfg.acme.ca_file);
        }
        if (auto st = (*acme)["storage"].value<std::string>()) cfg.acme.storage = resolve(base_dir, *st).string();
        else cfg.acme.storage = cfg.state_dir + "/acme";
    } else if (server.as_table() && server.as_table()->contains("acme")) {
        fail("server.acme must be a table { email, directory, ca, storage }");
    }
    if (auto pf = server["pid_file"].value<std::string>()) cfg.pid_file = pf->empty() ? std::string() : resolve(base_dir, *pf).string();
    else {
#ifdef __APPLE__
        cfg.pid_file = "/usr/local/var/run/agensio.pid";
#else
        cfg.pid_file = "/run/agensio.pid";
#endif
    }

    if (const auto* ct = root["cache"].as_table()) check_keys(*ct, {"[cache]"}, {}, "cache");
    auto cache = root["cache"];
    cfg.cache_max_file_size = size_node(cache["max_file_size"], cfg.cache_max_file_size, "cache.max_file_size");
    cfg.cache_max_size = size_node(cache["max_size"], cfg.cache_max_size, "cache.max_size");
    cfg.stream_chunk_size = size_node(cache["stream_chunk_size"], cfg.stream_chunk_size, "cache.stream_chunk_size");
    if (cfg.stream_chunk_size < 4096) fail("cache.stream_chunk_size must be at least 4096");
    cfg.cache_sendfile_min_size =
        size_node(cache["sendfile_min_size"], cfg.cache_sendfile_min_size, "cache.sendfile_min_size");
    if (auto f = cache["evict_fraction"].value<double>()) {
        if (!(*f > 0.0 && *f <= 1.0)) fail("cache.evict_fraction must be in (0, 1]");
        cfg.cache_evict_fraction = *f;
    }
    if (auto r = cache["revalidate_interval"].value<std::int64_t>()) {
        if (*r < 0) fail("cache.revalidate_interval must not be negative");
        cfg.cache_revalidate_s = static_cast<std::uint32_t>(*r);
    }
    if (auto m = cache["max_open_files"].value<std::int64_t>()) {
        if (*m < 0) fail("cache.max_open_files must not be negative");
        cfg.cache_max_open_files = static_cast<std::size_t>(*m);
    }
    if (auto p = cache["precompressed"].value<bool>()) cfg.cache_precompressed = *p;

    if (const auto* lt = root["log"].as_table()) check_keys(*lt, {"[log]"}, {}, "log");
    auto log = root["log"];
    if (auto a = log["access"].value<std::string>())
        cfg.log.access = (*a == "off" || a->empty()) ? std::string() : resolve(base_dir, *a).string();
    else cfg.log.access = resolve(base_dir, "logs/access.log").string();  // on by default (see CLAUDE.md)
    const std::string format = to_lower(log["format"].value_or(std::string("vhost_combined")));
    if (format == "vhost_combined") cfg.log.format = AccessLogFormat::vhost_combined;
    else if (format == "combined") cfg.log.format = AccessLogFormat::combined;
    else if (format == "json") cfg.log.format = AccessLogFormat::json;
    else fail("log.format must be \"vhost_combined\" (the default: Apache's, the requested host and the port first), \"combined\" or \"json\"");
    if (auto e = log["error"].value<std::string>())
        cfg.log.error = (*e == "stderr" || e->empty()) ? std::string("stderr") : resolve(base_dir, *e).string();
    cfg.log.level = to_lower(log["level"].value_or(std::string("warn")));
    if (cfg.log.level != "error" && cfg.log.level != "warn" && cfg.log.level != "info")
        fail("log.level must be \"error\", \"warn\" or \"info\"");

    // The included files are read first and sorted into site files and root additions (a
    // top-level `site = "<domain>"` string), so an additions file is at hand when its site is
    // parsed, whichever file defines the site; the sites themselves are parsed in the old
    // order: the main file's, then each include's.
    // Each included file is read on its own (docs/design-site-operations.md 26): a site file that
    // cannot be parsed is set aside with the parser's error; a root additions file that cannot be
    // loaded sets its site's file aside below (a site never runs without the locations root added).
    std::vector<RootAdditions> additions;
    struct SiteFile {
        toml::table table;
        fs::path file;
        bool owners;
    };
    std::vector<SiteFile> site_files;
    struct FailedAdditions {
        std::string file, error;
        bool foreign = false;  // known not to be the owner's file, whose word it is not
        bool claimed = false;  // a site of that name was parsed
    };
    std::map<std::string, FailedAdditions> failed_additions;  // the site's name -> the additions file that did not load
    auto hold = [&](const std::string& file, const std::string& error, const std::string& additions = {}) {
        if (cfg.held(file)) return;
        cfg.held_back.push_back({file, error, false});
        cfg.held_back.back().additions = additions;
    };
    // Load order (the main file first) and what each file set aside for its own error claims.
    std::map<std::string, std::size_t> order{{cfg.config_path.string(), 0}};
    std::map<std::string, std::vector<SiteClaim>> claims;
    std::set<std::string> names_unread;  // files whose [[site]] names the text scan could not read
    unsigned owner = 0;
#ifndef _WIN32
    struct stat main_st {};
    if (::stat(cfg.config_path.c_str(), &main_st) != 0) fail(cfg.config_path.string() + ": " + std::strerror(errno));
    owner = main_st.st_uid;
#endif
    for (auto& pattern : string_list(root["include"], "include")) {
        cfg.includes.push_back(pattern);
        const std::vector<fs::path> files = expand_include(base_dir, pattern, replace ? replace->file : fs::path());  // of one folder
        fs::path folder;
#ifndef _WIN32
        if (!files.empty()) folder = rootpath::safe_path(files.front().parent_path().empty() ? fs::path(".") : files.front().parent_path(), owner);
#endif
        for (const auto& file : files) {
            const std::string name = file.filename().string();
            const bool additions_name = name.size() > 10 && name.ends_with(".root.toml");
            order.emplace(file.string(), order.size());
            const bool replaced = replace && file.lexically_normal() == replace->file.lexically_normal();
            Included in = read_included(file, folder, owner);
            if (replaced) in.text = replace->text, in.read = true, in.owners = false;  // the control plane's, about to be written
            // A boundary exists where the server runs as `server.user` under a main file of root's;
            // without one the server is whoever started it, and every file is the owner's word.
            if (cfg.user.empty()) in.owners = true;
            const bool foreign = in.link || in.uid != owner;
            const std::string& text = in.text;
            cfg.file_digests[file.string()] = file_digest(text);
            if (text.starts_with("# agensio:managed ")) {  // sites.cpp kManagedMarker
                cfg.managed_files.insert(file.string());
                if (std::string preset = copied_preset(text); !preset.empty()) cfg.preset_copies[file.string()] = std::move(preset);
            }
            toml::table sub;
            try {
                if (!in.read) throw toml::parse_error("cannot be read, is no regular file or is above 16 MB", toml::source_region{});
                sub = toml::parse(text, file.string());
            } catch (const toml::parse_error& e) {
                const std::string error = file.string() + ":" + std::to_string(e.source().begin.line) + ": " + std::string(e.description());
                if (additions_name)  // TOML's words alone said nothing of a table of the site pasted in (the alpha.162 report's F3)
                    failed_additions[to_lower(name.substr(0, name.size() - 10))] = {
                        file.string(), site_table_error(e.description(), text, e.source().begin.line)
                                           ? error + " (" + std::string(kAdditionsHold) + ": a table of the site, [[site.response_headers]] say, goes in the "
                                                                                         "site's own file, through site_update on a managed site)"
                                           : error,
                        foreign};
                else {
                    hold(file.string(), error);
                    bool unread = false;
                    claims[file.string()] = claims_of_text(text, unread);
                    if (unread) names_unread.insert(file.string());
                }
                continue;
            }
            if (sub["site"].is_string()) {
                const std::string domain = to_lower(sub["site"].value_or(std::string()));
                try {
                    additions.push_back(parse_root_additions(std::move(sub), in, file, cfg.config_path, owner));
                } catch (const std::exception& e) {
                    failed_additions[domain] = {file.string(), e.what(), foreign};
                }
                continue;
            }
            site_files.push_back({std::move(sub), file, in.owners});
        }
    }
    // [addresses] (2026-10-07): named address sets for the sites' access rules ("@office").
    if (const auto* sets = root["addresses"].as_table()) {
        for (const auto& [k, v] : *sets) {
            const std::string name(k.str());
            bool ok = !name.empty() && name.size() <= 32 && ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= '0' && name[0] <= '9'));
            for (const char c : name) ok = ok && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-');
            if (!ok) fail("addresses." + name + ": a set's name is lower-case letters, digits, '_' and '-', at most 32");
            std::vector<std::string> list = string_list(root["addresses"][name], ("addresses." + name).c_str());
            if (list.empty()) fail("addresses." + name + " is empty: a set names the addresses it stands for");
            if (list.size() > 64) fail("addresses." + name + ": at most 64 entries; a longer list belongs in the firewall (docs/configuration.md 18)");
            for (const auto& e : list) {
                Cidr c;
                std::string err;
                if (e == "any" || (!e.empty() && e[0] == '@')) fail("addresses." + name + ": '" + e + "': a set holds addresses and ranges only");
                if (!parse_cidr(e, c, err)) fail("addresses." + name + ": " + err);
            }
            cfg.address_sets[name] = std::move(list);
        }
    } else if (root.contains("addresses")) {
        fail("'addresses' must be a table: [addresses] office = [\"203.0.113.7\", \"2001:db8:5::/64\"]");
    }
    // [mime_types] (0.1.0-alpha.100): root's content types for every site's files, before the sites read them.
    if (root.contains("mime_types")) cfg.mime_types = parse_mime_table(root["mime_types"], "mime_types", false);
    // [php.runtimes."X.Y"] (docs/design-php-versions.md 4): PHP versions that discovery does not find.
    if (root.contains("php")) parse_php_runtimes(root["php"], cfg);
    // The version of the sites that name none when root names none either: the newest installed now.
    if (cfg.php_version.empty())
        if (const auto rts = php::discover(cfg, php::system_fs()); !rts.empty()) cfg.php_newest = rts.back().version;
    for (const auto& text : cfg.trusted_proxies_text)
        if (const std::string why = trusted_entry(text, cfg, cfg.trusted_proxies); !why.empty()) fail("server.trusted_proxies: " + why);
    parse_sites_from(root, base_dir, cfg, path.filename().string(), &additions, cfg.config_path.string(), true);
    // The main file's sites share its fate. A file that is not its owner's says nothing about them, or whoever may write the
    // folder could stop every start: it is named, and the site is what the main file says.
    for (const auto& site : cfg.sites)
        if (auto f = failed_additions.find(site.server_names.front()); f != failed_additions.end()) {
            if (!f->second.foreign) fail(site.server_names.front() + ": its root additions file could not be loaded: " + f->second.error);
            f->second.claimed = true;
            hold(f->second.file, f->second.error + "; " + site.server_names.front() + ", a site of the main file, is served without it");
        }
    for (auto& [sub, file, owners] : site_files) {
        const std::size_t before = cfg.sites.size();
        std::string additions_failed;  // the root additions file the error is in, if it is
        try {
            check_one_line(sub, file.string());
            // The one table both files name: the main file's is every site's defaults, a site's own
            // goes below its [[site]] (docs/configuration.md 20).
            if (sub.contains("response_compression"))
                fail(file.filename().string() + ": [response_compression] here would be the main file's, every site's defaults; for a site write "
                     "[site.response_compression] below its [[site]], or response_compression = { ... } inside it");
            check_keys(sub, {}, {"site"}, file.filename().string(),
                       "an included file holds [[site]] tables; [server], [cache], [log], [control], [response_compression], include, [addresses], [mime_types] and "
                       "[php] belong in the main file");
            parse_sites_from(sub, file.parent_path(), cfg, file.filename().string(), &additions, file.string(), owners);
            for (std::size_t i = before; i < cfg.sites.size(); ++i)
                if (auto f = failed_additions.find(cfg.sites[i].server_names.front()); f != failed_additions.end()) {
                    f->second.claimed = true;
                    additions_failed = f->second.file;
                    fail(cfg.sites[i].server_names.front() + ": its root additions file could not be loaded, and the site is not served without it: " +
                         f->second.error);
                }
        } catch (const std::exception& e) {
            cfg.sites.erase(cfg.sites.begin() + static_cast<std::ptrdiff_t>(before), cfg.sites.end());
            for (RootAdditions& a : additions)
                if (a.failed) {
                    additions_failed = a.file.string();
                    a.failed = false;
                }
            hold(file.string(), e.what(), additions_failed);
            claims[file.string()] = claims_of(sub);
        }
    }
    // An additions file that did not load and whose site is nowhere (an empty or misspelt
    // `site`, or its site's own file set aside before its name was read) is named itself.
    for (const auto& [domain, f] : failed_additions)
        if (!f.claimed) hold(f.file, f.error);
    for (const auto& a : additions)
        if (!a.used) cfg.orphan_additions.push_back({a.file.string(), a.site});
    // A reload: a file set aside keeps the version of its sites the running configuration has.
    if (running)
        for (auto& h : cfg.held_back)
            for (const auto& site : running->sites)
                if (site.source == h.file) {
                    cfg.sites.push_back(site);
                    cfg.sites.back().carried = true;
                    h.carried = true;
                }
    // At a start, the record of the site files served at the last start or reload ranks the
    // conflicts below as the running configuration does on a reload (the alpha.63 report,
    // finding 1). Without it (the first start, a lost state directory) load order decides.
    if (use_record && !running) {
        const fs::path record = served_record(cfg);
        std::string text, line;
        cfg.served_record_read = read_site_file(record, text);
        if (!cfg.served_record_read) {  // absent, or this account may not read it (a -t that is not root)
            std::error_code ec;
            const bool there = fs::exists(record, ec);
            if (ec) cfg.served_record_problem = ec.message();
            else if (there) cfg.served_record_problem = fs::is_regular_file(record, ec) ? "this account cannot open it" : "it is no regular file";
        }
        for (std::istringstream in(text); std::getline(in, line);) {
            const std::size_t sp = line.find(' ');
            if (sp == std::string::npos || sp == 0) continue;
            std::size_t digest = 0;
            if (std::from_chars(line.data(), line.data() + sp, digest).ec != std::errc()) continue;
            cfg.served_before[line.substr(sp + 1)] = digest;
        }
    }
    // A file set aside for its own error keeps a claim on its names (the alpha.62 report, finding
    // 1: at start a duplicate took a broken file's name over, without its access rule). A file
    // claiming one of them on one of its addresses yields with it when it would have yielded to
    // the file loaded: it ranks lower (file_rank: the record makes a file served before outrank a
    // newcomer at a start too), or as low and later in load order. A carried version takes part
    // in the conflicts itself; the main file never yields.
    {
        const std::string main_file = cfg.config_path.string();
        std::map<std::string, std::string> yields;  // file -> why
        for (const auto& [file, list] : claims) {
            const Config::HeldBack* h = cfg.held(file);
            if (!h || h->carried) continue;
            const std::string by = fs::path(file).filename().string();
            const int held_rank = file_rank(cfg, running, file);
            for (const auto& site : cfg.sites) {
                if (site.source == main_file || site.carried || yields.count(site.source)) continue;
                const int rank = file_rank(cfg, running, site.source);
                if (rank > held_rank) continue;
                const bool by_order = rank == held_rank && !running && !cfg.served_record_read;  // a start without the record
                const bool keeps = rank == held_rank && order[site.source] < order[file];
                if (keeps && !by_order) continue;
                const bool site_catch_all = site.is_default || std::find(site.server_names.begin(), site.server_names.end(), "*") != site.server_names.end();
                for (const auto& c : list) {
                    std::string what;  // the name (or the catch-all) on the address both claim
                    for (const auto& la : site.listen) {
                        if (std::find(c.listen.begin(), c.listen.end(), la) == c.listen.end()) continue;
                        for (const auto& n : site.server_names)
                            if (n != "*" && std::find(c.names.begin(), c.names.end(), n) != c.names.end()) {
                                what = n + " on " + display_listen(la) + " is claimed by " + by;
                                break;
                            }
                        if (what.empty() && c.catch_all && site_catch_all) what = display_listen(la) + " has a catch-all site in " + by;
                        if (!what.empty()) break;
                    }
                    if (what.empty()) continue;
                    if (keeps) {
                        cfg.order_decided.push_back(what + ", which is set aside for its own error; " + fs::path(site.source).filename().string() +
                                                    " loads before it and keeps it");
                        break;
                    }
                    yields[site.source] = what + ", which is set aside for its own error; neither is served until it loads";
                    if (by_order) cfg.order_decided.push_back(yields[site.source]);
                    break;
                }
            }
        }
        for (const auto& [file, why] : yields) {
            std::erase_if(cfg.sites, [&](const SiteConfig& x) { return x.source == file; });
            cfg.held_back.push_back({file, why, false});
        }
        // A site whose names could not be read claims nothing: say so where the file is named.
        for (auto& h : cfg.held_back)
            if (names_unread.count(h.file) && !h.carried) h.error += " (a site's names in it could not be read, so another file claiming them is served)";
    }
    // Conflicts between files: one is set aside and the checks run again until none is left.
    set_aside_until_clean(cfg, running, first_site_conflict);

    if (cfg.sites.empty()) {
        std::string why;
        for (const auto& h : cfg.held_back) why += "\n  " + h.file + ": " + h.error;
        fail(path.string() + (why.empty() ? ": no [[site]] defined" : ": no site could be loaded; every site file was set aside:" + why));
    }


    if (auto ct = root["control"].as_table()) {
        check_keys(*ct, {"[control]"}, {}, "control");
        cfg.control.enabled = true;
        if (auto s = (*ct)["socket"].value<std::string>()) cfg.control.socket = resolve(base_dir, *s).string();
        else {
#ifdef __APPLE__
            cfg.control.socket = "/usr/local/var/run/agensio/control.sock";
#else
            cfg.control.socket = "/run/agensio/control.sock";
#endif
        }
        cfg.control.admins = account_name((*ct)["admins"], "control.admins");
        cfg.control.operators = account_name((*ct)["operators"], "control.operators");
        cfg.control.viewers = account_name((*ct)["viewers"], "control.viewers");
        if (auto sr = (*ct)["sites_root"].value<std::string>()) cfg.control.sites_root = resolve(base_dir, *sr).string();
        cfg.control.provision = (*ct)["provision"].value_or(true);
        cfg.control.install = (*ct)["install"].value_or(true);
        cfg.control.install_private = (*ct)["install_private"].value_or(false);
        if (auto ca = (*ct)["install_ca"].value<std::string>()) cfg.control.install_ca = resolve(base_dir, *ca).string();
        cfg.control.upload_max = size_node((*ct)["upload_max"], cfg.control.upload_max, "control.upload_max");
        if (auto sl = (*ct)["site_limits"].as_table()) {
            check_keys(*sl, {}, {"max_body_size", "memory_limit", "max_execution_time", "max_input_time", "children", "max_requests"},
                       "control.site_limits");
            auto& lim = cfg.control.site_limits;
            lim.max_body_size = size_node((*sl)["max_body_size"], lim.max_body_size, "control.site_limits.max_body_size");
            lim.memory_limit = size_node((*sl)["memory_limit"], lim.memory_limit, "control.site_limits.memory_limit");
            auto count = [&](const char* key, unsigned& target) {
                if (auto v = (*sl)[key].value<std::int64_t>()) {
                    if (*v < 1 || *v > 100000000) fail(std::string("control.site_limits.") + key + " out of range");
                    target = static_cast<unsigned>(*v);
                }
            };
            count("max_execution_time", lim.max_execution_time);
            count("max_input_time", lim.max_input_time);
            count("children", lim.children);
            count("max_requests", lim.max_requests);
        } else if ((*ct).contains("site_limits")) {
            fail("control.site_limits must be a table: { max_body_size = \"512MB\", memory_limit = \"512M\", max_execution_time = 300, max_input_time = 300, children = 32, max_requests = 1000000 }");
        }
        // Site tasks (F13): the interpreters' directories are root's decision alone, so they
        // live here and nowhere else; none may lie below sites_root, where a site could write.
        if (auto rt = (*ct)["runtimes"].as_table()) {
            const std::string sites = cfg.control.sites_root.empty() ? std::string("/var/www") : cfg.control.sites_root;
            for (const auto& [k, v] : *rt) {
                const std::string name(k.str());
                std::string* target = name == "ruby" ? &cfg.control.runtimes.ruby : name == "node" ? &cfg.control.runtimes.node
                                    : name == "php" ? &cfg.control.runtimes.php : name == "python3" ? &cfg.control.runtimes.python3 : nullptr;
                if (!target) fail("control.runtimes: unknown runtime \"" + name + "\" (ruby, node, php, python3)");
                const auto dir = v.value<std::string>();
                if (!dir || dir->empty() || (*dir)[0] != '/') fail("control.runtimes." + name + " must be an absolute directory, e.g. \"/usr/bin\"");
                std::string clean = fs::path(*dir).lexically_normal().string();
                while (clean.size() > 1 && clean.back() == '/') clean.pop_back();
                if (clean == sites || (clean.size() > sites.size() && clean.compare(0, sites.size(), sites) == 0 && clean[sites.size()] == '/'))
                    fail("control.runtimes." + name + ": " + clean + " is below sites_root, where a site could write its own interpreter");
                *target = clean;
            }
        } else if ((*ct).contains("runtimes")) {
            fail("control.runtimes must be a table: { ruby = \"/usr/bin\", node = \"/usr/bin\", php = \"/usr/bin\", python3 = \"/usr/bin\" }");
        }
        if (auto tl = (*ct)["task_limits"].as_table()) {
            for (const auto& [k, v] : *tl)
                if (k.str() != "timeout" && k.str() != "processes")
                    fail("control.task_limits: unknown key \"" + std::string(k.str()) + "\" (timeout, processes)");
            if (auto v = (*tl)["timeout"].value<std::int64_t>()) {
                if (*v < 5 || *v > 86400) fail("control.task_limits.timeout must be 5 to 86400 seconds");
                cfg.control.task_timeout = static_cast<unsigned>(*v);
            } else if ((*tl).contains("timeout")) {
                fail("control.task_limits.timeout must be a number of seconds");
            }
            if (auto v = (*tl)["processes"].value<std::int64_t>()) {
                if (*v < 16 || *v > 65536) fail("control.task_limits.processes must be 16 to 65536");
                cfg.control.task_processes = static_cast<unsigned>(*v);
            } else if ((*tl).contains("processes")) {
                fail("control.task_limits.processes must be a number");
            }
        } else if ((*ct).contains("task_limits")) {
            fail("control.task_limits must be a table: { timeout = 1200, processes = 512 }");
        }
        cfg.control.task_downloads = (*ct)["task_downloads"].value_or(true);
        if (auto fh = (*ct)["file_history"].as_table()) {
            for (const auto& [k, v] : *fh)
                if (k.str() != "versions" && k.str() != "days")
                    fail("control.file_history: unknown key \"" + std::string(k.str()) + "\" (versions, days)");
            if (auto v = (*fh)["versions"].value<std::int64_t>()) {
                if (*v < 0 || *v > 100) fail("control.file_history.versions must be 0 to 100 (0: nothing is kept, a delete removes for good)");
                cfg.control.file_history_versions = static_cast<unsigned>(*v);
            } else if ((*fh).contains("versions")) {
                fail("control.file_history.versions must be a number");
            }
            if (auto v = (*fh)["days"].value<std::int64_t>()) {
                if (*v < 1 || *v > 3650) fail("control.file_history.days must be 1 to 3650");
                cfg.control.file_history_days = static_cast<unsigned>(*v);
            } else if ((*fh).contains("days")) {
                fail("control.file_history.days must be a number of days");
            }
        } else if ((*ct).contains("file_history")) {
            fail("control.file_history must be a table: { versions = 5, days = 30 }");
        }
        if (auto v = (*ct)["app_ports"].value<std::string>()) {
            // "LOW-HIGH", 1024 <= LOW <= HIGH <= 65535, or "" for none (docs/design-site-operations.md 28.11).
            const std::string& r = *v;
            const std::size_t dash = r.find('-');
            const auto number = [](std::string_view d) -> long {
                if (d.empty() || d.size() > 5 || d.find_first_not_of("0123456789") != std::string_view::npos) return -1;
                long n = 0;
                for (char c : d) n = n * 10 + (c - '0');
                return n;
            };
            const long lo = dash == std::string::npos ? -1 : number(std::string_view(r).substr(0, dash));
            const long hi = dash == std::string::npos ? -1 : number(std::string_view(r).substr(dash + 1));
            if (r.empty()) {
                cfg.control.app_port_low = cfg.control.app_port_high = 0;
            } else if (lo < 1024 || hi < lo || hi > 65535) {
                fail("control.app_ports must be \"LOW-HIGH\", two ports from 1024 to 65535, the first not above the second (\"8100-8999\"), or \"\" for none");
            } else {
                cfg.control.app_port_low = static_cast<unsigned>(lo);
                cfg.control.app_port_high = static_cast<unsigned>(hi);
            }
        } else if ((*ct).contains("app_ports")) {
            fail("control.app_ports must be a string, \"8100-8999\"");
        }
        if (auto v = (*ct)["trash_keep"].value<std::int64_t>()) {
            if (*v < 0 || *v > 3650) fail("control.trash_keep must be 0 to 3650 days (0: entries stay until trash-delete)");
            cfg.control.trash_keep = static_cast<unsigned>(*v);
        } else if ((*ct).contains("trash_keep")) {
            fail("control.trash_keep must be a number of days");
        }
        if (auto v = (*ct)["host_protection"].value<std::string>()) {
            if (*v != "check" && *v != "external" && *v != "off")
                fail("control.host_protection must be \"check\" (health warns when the firewall limits or the fail2ban jail are missing), \"external\" (a panel or the administrator manages them: informational) or \"off\"");
            cfg.control.host_protection = *v;
        } else if ((*ct).contains("host_protection")) {
            fail("control.host_protection must be a string: \"check\", \"external\" or \"off\"");
        }
        if (auto a = (*ct)["audit"].value<std::string>()) cfg.control.audit = resolve(base_dir, *a).string();
        else if (cfg.log.error != "stderr") cfg.control.audit = (fs::path(cfg.log.error).parent_path() / "audit.log").string();
        else cfg.control.audit = resolve(base_dir, "logs/audit.log").string();
    } else if (root.contains("control")) {
        fail("control must be a table: [control] with socket, admins, operators, viewers, audit");
    }
    // The compiled rewrite lists no site of this configuration uses (a site removed, its rules
    // changed, a file set aside) go with the configuration they came from.
    if (!cfg.rewrite_sets.empty()) {
        std::unordered_set<const rewrite::RuleSet*> used;
        for (const SiteConfig& site : cfg.sites)
            if (site.rewrites) used.insert(site.rewrites.get());
        std::erase_if(cfg.rewrite_sets, [&](const auto& entry) { return !used.contains(entry.second.get()); });
    }
    cfg.path_patterns = rewrite::Patterns();
    return cfg;
}

json::Value preset_catalog() {
    json::Value list = json::Value::array();
    const auto refused = [](const std::string& app) {  // what the preset refuses on every site that has it, as `refuse` patterns
        json::Value patterns = json::Value::array();
        for (const std::string& text : preset_patterns(app)) patterns.push(text);
        return patterns;
    };
    list.push(json::Value::object().set("app", "static").set("summary", "Static files only: the root's files with the site's index, try_files and caching; no PHP.")
                  .set("root", "the document root").set("php", "none"));
    for (const auto& p : kPhpPresets) {
        json::Value v = json::Value::object().set("app", p.name).set("summary", p.summary);
        // What the application needs of its PHP (docs/design-php-versions.md 7), from its own page.
        if (const php::AppRequirements* r = php::app_requirements(p.name)) {
            json::Value req = json::Value::object().set("min", r->min).set("recommended", r->recommended).set("tested", r->tested);
            json::Value need = json::Value::array(), advise = json::Value::array();
            for (const auto& e : r->required) need.push(e);
            for (const auto& e : r->recommended_ext) advise.push(e);
            req.set("required_extensions", std::move(need)).set("recommended_extensions", std::move(advise)).set("source", r->source).set("checked", r->checked);
            v.set("php_requirements", std::move(req));
        }
        v.set("root", *p.subdir ? std::string("the project directory; its ") + p.subdir + "/ is served" + (p.subdir_required ? "" : " when it holds index.php")
                                 : std::string("the document root"));
        if (!p.any_php) v.set("php", "only /index.php runs; any other .php is refused (404)");
        else if (p.php_dirs.empty()) v.set("php", "every .php runs through FastCGI");
        else {
            std::string dirs;
            for (const char* d : p.php_dirs) dirs += std::string(dirs.empty() ? "" : " and ") + d;
            for (const char* e : p.entries) dirs += std::string(", and ") + e;
            v.set("php", "a .php runs only directly in " + dirs + "; any other .php below a directory is refused (404), as the application's own server rules say "
                         "(a .php suffix location per directory with scripts_only_directly_in, which any site can write)");
        }
        v.set("front_controller", p.front_controller);
        v.set("refuse", refused(p.name));
        json::Value regenerated = json::Value::array();
        for (const auto& sh : p.shields)
            if (sh.fallback) regenerated.push(sh.path);
        // Shields that serve certain endings alone (Grav's user/accounts, user/data).
        json::Value only = json::Value::object();
        for (const auto& sh : p.shields) {
            if (!sh.allow) continue;
            json::Value endings = json::Value::array();
            for (const auto& e : *sh.allow) endings.push(e);
            only.set(sh.path, std::move(endings));
        }
        v.set("serves_only", std::move(only));
        v.set("missing_reaches_front_controller", std::move(regenerated));
        json::Value secrets = json::Value::array();
        for (const char* n : p.secrets) secrets.push(n);
        v.set("secrets", std::move(secrets));
        v.set("uploads", *p.uploads ? json::Value(p.uploads) : json::Value(nullptr));
        v.set("source", *p.source ? json::Value(p.source) : json::Value(nullptr));
        if (const auto admin = preset_admin_paths(p.name); !admin.empty()) {  // what rules.admin restricts, on request only
            json::Value paths = json::Value::array();
            for (const auto& a : admin) {
                json::Value e = json::Value::object().set("path", a.path).set("match", a.exact ? "exact" : "prefix");
                if (a.login) e.set("login", true);
                paths.push(std::move(e));
            }
            v.set("admin_paths", std::move(paths));
        }
        list.push(std::move(v));
    }
    list.push(json::Value::object().set("app", "proxy").set("summary", "Reverse proxy: every request goes to the site's upstream (Node, Rails, Go, Java, WebSockets); no root needed.")
                  .set("root", "none").set("php", "none"));
    {
        json::Value names = json::Value::array(), secrets = json::Value::array();
        for (const auto& n : tasks::names("rails")) names.push(n);
        for (const auto& s : preset_secrets("rails")) secrets.push(s);
        list.push(json::Value::object().set("app", "rails")
                      .set("summary", "Ruby on Rails: every request goes to the application server (Puma) on the site's upstream; root is the project "
                                      "directory, where site_task runs the preset's named commands as the site's account (gem_install_rails, rails_new, "
                                      "bundle_install, db_prepare, db_migrate, assets_precompile; site_tasks_list shows them).")
                      .set("root", "the project directory (nothing is served from it directly: every request goes to the upstream)")
                      .set("php", "none").set("tasks", std::move(names)).set("secrets", std::move(secrets))
                      .set("refuse", refused("rails")));
    }
    {
        json::Value names = json::Value::array(), secrets = json::Value::array();
        for (const auto& n : tasks::names("redmine")) names.push(n);
        for (const auto& s : preset_secrets("redmine")) secrets.push(s);
        list.push(json::Value::object().set("app", "redmine")
                      .set("summary", "Redmine, the Rails project tracker, installed from its release archive: the rails preset's routing, refusals "
                                      "and tasks for an existing application (bundle_install, database_config, db_migrate, assets_precompile), plus "
                                      "Redmine's own: gemfile_local (Puma, which Redmine keeps in its test group), load_default_data, plugins_migrate.")
                      .set("root", "the project directory, where Redmine's archive is unpacked (nothing is served from it directly)")
                      .set("php", "none").set("tasks", std::move(names)).set("secrets", std::move(secrets)).set("refuse", refused("redmine"))
                      .set("source", "https://www.redmine.org/releases/redmine-{version}.tar.gz (site_install with version, e.g. 7.0.1; pass the "
                                     "sha256 redmine.org publishes)"));
    }
    for (const char* app : {"django", "wagtail"}) {
        const bool wagtail = std::string_view(app) == "wagtail";
        json::Value names = json::Value::array(), secrets = json::Value::array();
        for (const auto& n : tasks::names(app)) names.push(n);
        for (const auto& s : preset_secrets(app)) secrets.push(s);
        list.push(json::Value::object().set("app", app)
                      .set("summary", wagtail
                          ? "Wagtail, the Django CMS: the django preset's routing and tasks, with startproject running wagtail start (venv_create, "
                            "pip_install wagtail gunicorn, startproject, then the django tasks); Wagtail's documents are served only through its own view, so /media/documents/ "
                            "is never answered from disk. /static/ caches a name that carries Django's content hash (name.<12 hex>.ext, a response_headers "
                            "pattern rule of the preset's) for a year, any other name for five minutes."
                          : "Django: /static/ (collectstatic's output) and /media/ (uploads) are served from the project directory, everything else "
                            "goes to the application server (Gunicorn) on the site's upstream. project names the Python package; site_task runs "
                            "the preset's named commands as the site's account in a virtualenv of the site's own (venv_create, pip_install: any "
                            "packages, confirmed by the user in person; startproject, pip_install_requirements, django_settings, migrate, "
                            "collectstatic, createsuperuser, check_deploy).")
                      .set("root", "the project directory (manage.py); only /static/ and /media/ below it are served")
                      .set("project", "required: the Python package of the project (NAME/settings, NAME/wsgi.py)")
                      .set("served_from_disk", json::Value::array().push("/static/").push("/media/"))
                      .set("php", "none").set("tasks", std::move(names)).set("secrets", std::move(secrets)).set("refuse", refused(app)));
    }
    {
        json::Value names = json::Value::array();
        for (const auto& n : tasks::names("node")) names.push(n);
        list.push(json::Value::object().set("app", "node")
                      .set("summary", "Node.js: every request goes to the application on the site's upstream (it serves its own files, WebSockets "
                                      "included); root is the project directory (package.json), where site_task runs npm as the site's account "
                                      "(npm_ci from the lockfile, npm_run for a script of package.json); entry names the file the rendered "
                                      "unit starts with root's node, bound to the upstream's loopback address (HOST and PORT).")
                      .set("root", "the project directory (package.json; nothing is served from it directly: every request goes to the upstream)")
                      .set("entry", "the file node runs, relative to root (server/server.js); site_install's facts guess it from package.json")
                      .set("php", "none").set("tasks", std::move(names)).set("refuse", refused("node")));
    }
    for (const char* app : {"laravel-rust", "laravel-go"}) {
        const bool rust = std::string_view(app) == "laravel-rust";
        json::Value names = json::Value::array(), secrets = json::Value::array();
        for (const auto& n : tasks::names(app)) names.push(n);
        for (const auto& x : preset_secrets(app)) secrets.push(x);
        list.push(json::Value::object().set("app", app)
                      .set("summary", std::string(rust ? "Laravel Rust" : "Laravel Go") +
                                          ": an application compiled to one binary that serves plain HTTP on the site's upstream (127.0.0.1:PORT, its "
                                          "SERVER_HOST and SERVER_PORT); every request goes to it but /build/, the built frontend, served from "
                                          "public/build/ for a year. Installed from a release archive built elsewhere (the binary, public/, storage/" +
                                          (rust ? ", resources/views/" : "") + "); answers streamed, so event streams pass as written; bodies up to 16 MB, "
                                          "the framework's own limit. The application must trust 127.0.0.1 as its proxy (" +
                                          (rust ? "middleware.trust_proxies([\"127.0.0.1\"]) in src/app.rs" : "m.Proxies = []string{\"127.0.0.1\"} in bootstrap/app.go") +
                                          ") and APP_URL must be the site's https:// name.")
                      .set("root", "the project directory: the binary, public/, storage/" + std::string(rust ? ", resources/views/" : "") +
                                       " (only public/build/ is served from it)")
                      .set("entry", std::string("the binary, relative to root (") + (rust ? "target/release/NAME, or where the archive put it" : "app") +
                                        "); site_install's facts find it")
                      .set("served_from_disk", json::Value::array().push("/build/"))
                      .set("php", "none").set("tasks", std::move(names)).set("secrets", std::move(secrets)).set("refuse", refused(app)));
    }
    return json::Value::object().set("presets", std::move(list))
        .set("note", "agensio never reads .htaccess; a preset provides the refusals an application's .htaccess would, as refuse patterns (refuse above): 404 for the path a pattern names and everything below it, in any case of its letters, whichever location would have answered. Nothing a site adds lifts one: a location, a redirect or a rewrite rule that such a pattern covers whole is refused when the site loads. The site's own refuse adds to them; site_show lists the two apart (refuse, refuse_preset) and path_check names the pattern and whose it is. An ending (*.sql) names files, so it is not asked of what follows a script that runs: /index.php/x.sql is the script's to answer. serves_only: below these directories a file with any other ending is 404. missing_reaches_front_controller: below these a missing file goes to the application, which makes it. A hand-written [[site.location]] with the path of a preset's location replaces it, and the preset's response_headers rules for that directory go with it (response_headers_preset in site_show: a lifetime, Django's media fields); what the preset refuses there stays. A [[site.response_headers]] rule the site writes at such a directory decides the fields it names there, the preset's deciding the rest. To publish a file the preset refuses (WordPress's readme.html), a managed site takes its own copy of the preset (site_update's from_preset: wordpress, laravel, drupal, grav), whose patterns are then the site's rules.refuse, and leaves that one out; a site file is written without app, from the lines agensio -t --explain prints, less that pattern. What every PHP site refuses (*.sql, *.log, backups, SQLite files) stays on a copy. The credential files' common copies (wp-config.txt, wp-config.old, wp-config.php.txt, wp-config.php.old) are in the list, and a copy that ends in .bak, .orig, .save, .swp or ~ or begins with a dot is refused as any such file is. A copy of another name is served if it is there (wp-config.php.2024): refuse = [\"/wp-config.*\"] on the site takes every ending, and refuse is also where a site on app = php names its own application's files (/config.php).");
}

std::vector<std::string> preset_secrets(const std::string& app) {
    std::vector<std::string> out;
    if (const PhpPreset* p = php_preset(app))
        for (const char* n : p->secrets) out.emplace_back(n);
    // Rails: the key that decrypts the credentials, per-environment keys, the database
    // settings, secrets.yml (secret_key_base before Rails 5.2's credentials, kept by applications
    // upgraded since; the alpha.134 report, S2), and storage/ (the SQLite databases and Active
    // Storage's files).
    if (app == "rails") out = {"/config/master.key", "/config/credentials", "/config/database.yml", "/config/secrets.yml", "/storage"};
    // Redmine: its database and SMTP settings and the secret generate_secret_token writes.
    if (app == "redmine")
        out = {"/config/database.yml", "/config/configuration.yml", "/config/initializers/secret_token.rb", "/config/master.key", "/config/credentials"};
    // Django: the SQLite database of the generated settings (the secret key and a database
    // password live in the site's environment, never in the tree).
    if (python_app(app)) out = {"/db.sqlite3"};
    // Laravel Rust and Laravel Go: the application's .env, where a key or a database password may be
    // (agensio gives the unit the site's environment file, which wins over it).
    if (binary_app(app)) out = {"/.env"};
    return out;
}

std::string preset_uploads(const std::string& app) {
    const PhpPreset* p = php_preset(app);
    return p ? p->uploads : "";
}

std::string preset_source(const std::string& app, const std::string& version) {
    // Redmine publishes each release at a fixed address; a version is required (there is no
    // "latest" address) and must be digits and dots, so nothing else can reach the URL.
    if (app == "redmine") {
        if (version.empty() || version.size() > 16 || version.find_first_not_of("0123456789.") != std::string::npos || version.front() == '.' ||
            version.back() == '.' || version.find("..") != std::string::npos)
            return "";
        return "https://www.redmine.org/releases/redmine-" + version + ".tar.gz";
    }
    const PhpPreset* p = php_preset(app);
    if (!p || !*p->source) return "";
    if (version.empty()) return p->source;
    if (!*p->source_versioned) return "";
    std::string url = p->source_versioned;
    const std::size_t at = url.find("{version}");
    if (at != std::string::npos) url.replace(at, 9, version);
    return url;
}

std::vector<AdminPath> preset_admin_paths(const std::string& app) {
    // WordPress: the dashboard directory, and the login page (WordPress's hardening guide
    // protects /wp-admin/; admin-ajax.php and the login page's files stay open, finalize_site).
    if (app == "wordpress") return {{"/wp-admin", false, false}, {"/wp-login.php", true, true}};
    // Drupal: its admin routes and the PHP entry points the community's hardening advice
    // restricts (update.php, core/install.php, core/authorize.php, core/rebuild.php), and the login.
    if (app == "drupal")
        return {{"/admin", false, false},        {"/update.php", true, false},  {"/core/install.php", true, false},
                {"/core/authorize.php", true, false}, {"/core/rebuild.php", true, false}, {"/user/login", false, true}};
    return {};
}

std::vector<std::string> preset_login_paths(const std::string& app) {
    std::vector<std::string> out;
    if (const PhpPreset* p = php_preset(app))
        for (const char* l : p->login_paths) out.emplace_back(l);
    // The proxy family: Redmine's and Django's are fixed by the application; a plain rails,
    // node or proxy site names its own (login_paths), as does a plain php one.
    if (app == "redmine") out.emplace_back("/login");
    if (app == "django") out.emplace_back("/admin/login/");
    if (app == "wagtail") {
        out.emplace_back("/admin/login/");
        out.emplace_back("/django-admin/login/");
    }
    return out;
}

std::string check_public_archive(const std::string& p) {
    const std::string shown = "'" + p.substr(0, 80) + (p.size() > 80 ? "...'" : "'");
    if (p.empty() || p[0] != '/') return shown + " must start with '/' (a path as served from the site's root)";
    if (p == "/") return "'/' would accept the whole site: name the files, or a directory ending in '/'";
    if (p.size() > 1024) return shown + " is longer than 1024 characters";
    for (const unsigned char c : p)
        if (c < 0x20 || c == 0x7f) return shown + " holds a control character";
    // No pattern ever matches (the alpha.97 report: "/db/*.sql" loaded and accepted nothing).
    if (p.find_first_of("*?[") != std::string::npos) return shown + ": exact paths and directories only, no wildcards ('*', '?', '['); a directory ending in '/' accepts all below it";
    std::string_view rest(p);
    rest.remove_prefix(1);
    if (rest.ends_with('/')) rest.remove_suffix(1);  // a directory: all below it
    while (true) {
        const std::size_t slash = rest.find('/');
        const std::string_view seg = rest.substr(0, slash);
        if (seg.empty() || seg == "." || seg == "..") return shown + " has an empty, '.' or '..' segment: a normalised path as served";
        if (slash == std::string_view::npos) break;
        rest.remove_prefix(slash + 1);
    }
    return {};
}

bool hsts_duration(std::string_view text, std::uint64_t max, std::uint64_t& out) { return duration_seconds(text, max, out); }

// mime_types (0.1.0-alpha.100, docs/configuration.md 6c).
std::string mime_key(const std::string& key) {
    if (!key.empty() && key[0] == '/') return key;
    std::string k = to_lower(key);
    if (!k.empty() && k[0] == '.') k.erase(0, 1);
    return k;
}

namespace {
std::string_view trim_ows(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}
}  // namespace

bool scriptable_type(std::string_view type) {
    const std::string t = to_lower(std::string(trim_ows(type.substr(0, type.find(';')))));
    return t == "text/html" || t == "application/xhtml+xml" || t == "image/svg+xml" || t == "text/xml" || t == "application/xml" || t.ends_with("+xml") ||
           t == "text/javascript" || t == "application/javascript" || t == "application/x-javascript" || t == "text/ecmascript" ||
           t == "application/ecmascript";
}

namespace {

bool tchar(char c) {  // RFC 9110 5.6.2
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || std::string_view("!#$&'*+-.^_`|~").find(c) != std::string_view::npos;
}

bool token(std::string_view s) {
    if (s.empty()) return false;
    for (const char c : s)
        if (!tchar(c)) return false;
    return true;
}

// type "/" subtype, then at most a charset parameter (RFC 9110 8.3.1: media-type).
bool media_type(std::string_view v) {
    const std::size_t semi = v.find(';');
    const std::string_view main = trim_ows(v.substr(0, semi));
    const std::size_t slash = main.find('/');
    if (slash == std::string_view::npos || !token(main.substr(0, slash)) || !token(main.substr(slash + 1))) return false;
    if (semi == std::string_view::npos) return true;
    const std::string_view param = trim_ows(v.substr(semi + 1));
    const std::size_t eq = param.find('=');
    return eq != std::string_view::npos && to_lower(std::string(trim_ows(param.substr(0, eq)))) == "charset" && token(trim_ows(param.substr(eq + 1)));
}

// Endings whose file is an archive or a compressed download: a coding there would have the browser
// unpack what the visitor meant to save (Apache's AddEncoding x-gzip .gz over every .gz, .tar.gz
// downloads included, the classic trap). A two-part ending naming what is inside ("js.gzip",
// "html.br", "txt.gz") is a file stored compressed on purpose, unless that is a tar.
bool archive_ending(std::string_view e) {
    const std::size_t dot = e.rfind('.');
    const std::string_view last = dot == std::string_view::npos ? e : e.substr(dot + 1);
    auto any_of = [&](std::initializer_list<std::string_view> list) { return std::find(list.begin(), list.end(), last) != list.end(); };
    if (any_of({"zip", "7z", "rar", "tar", "tgz", "tbz", "tbz2", "txz", "tzst", "tlz"})) return true;  // containers, whatever is before
    if (!any_of({"gz", "br", "zst", "bz2", "xz", "lz4", "lzma", "lz", "z"})) return false;
    if (dot == std::string_view::npos) return true;  // a bare compressed file: a download
    const std::string_view head = e.substr(0, dot);
    return head == "tar" || head.ends_with(".tar");
}

}  // namespace

std::string mime_entry_problem(const std::string& written, const MimeType& t, bool site) {
    const std::string key = mime_key(written);
    const std::string shown = "'" + written.substr(0, 80) + "'";
    if (key.empty()) return shown + ": an ending (\"sh\", \"js.gzip\") or a path as served (\"/.well-known/apple-app-site-association\")";
    if (key[0] == '/') {
        if (key.size() > 256) return shown + ": a path is at most 256 characters";
        if (key.back() == '/') return shown + " names a directory: an entry names the path a file is served at";
        for (const char c : key)
            if (!redirect::path_char(static_cast<unsigned char>(c)) && c != '/') return shown + ": a path of URL characters (letters, digits, - . _ ~ ! $ & ' ( ) * + , ; = : @ /), written as it reads decoded";
        if (key.find("//") != std::string::npos || key.find("/./") != std::string::npos || key.find("/../") != std::string::npos || key.ends_with("/.") ||
            key.ends_with("/.."))
            return shown + " must be a normalised path: no '//', no '.' or '..' segments";
    } else {
        if (key.size() > 32) return shown + ": an ending is at most 32 characters";
        if (key.front() == '.' || key.back() == '.' || key.find("..") != std::string::npos)
            return shown + ": an ending's dots go between its parts (\"js.gzip\")";
        for (const char c : key)
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '+' || c == '-' || c == '_'))
                return shown + ": an ending of letters, digits, '+', '-', '_' and dots between its parts";
    }
    if (t.type.empty() || t.type.size() > 128 || !media_type(t.type))
        return shown + " = '" + t.type.substr(0, 80) + "': a media type, type/subtype with at most a charset (\"text/plain; charset=utf-8\"), at most 128";
    if (!t.encoding.empty() && t.encoding != "gzip" && t.encoding != "br")
        return shown + ": encoding is \"gzip\" or \"br\", the codings a file is stored with that browsers decode";
    if (!t.encoding.empty() && key[0] != '/' && archive_ending(key))
        return shown + ": no encoding on an archive's ending: a browser would unpack the download and save its contents under the archive's name; "
                       "an archive is served as it is";
    if (site && scriptable_type(t.type)) {
        // A file stored compressed is judged by its ending without the coding's ("js.gzip" by js).
        std::string probe = key[0] == '/' ? key : "/x." + key;
        if (!t.encoding.empty() && key[0] != '/' && key.find('.') != std::string::npos) probe = "/x." + key.substr(0, key.rfind('.'));
        if (!scriptable_type(mime_for_path(probe)))
            return shown + " = '" + t.type + "' would have browsers run the scripts in such a file on the site's origin (an uploaded file of that name "
                           "becomes a page or a script): a site gives an HTML, XML, SVG or JavaScript type only to an ending that has one already "
                           "(html, xhtml, svg, xml, js); root's [mime_types] in the main file can, with a warning";
    }
    return "";
}

std::string load_mime_types(const json::Value& v, MimeTypes& out, bool site) {
    out = MimeTypes{};
    if (v.type() != json::Value::Type::object)
        return "mime_types is an object of endings or paths and types: {\"sh\": \"text/plain; charset=utf-8\", \"svgz\": {\"type\": \"image/svg+xml\", \"encoding\": \"gzip\"}} ({} clears it)";
    if (v.members().size() > 64) return "mime_types: at most 64 entries a site";
    for (const auto& [k, e] : v.members()) {
        MimeType t;
        t.from = site ? MimeType::From::site : MimeType::From::server;
        if (e.type() == json::Value::Type::string) {
            t.type = std::string(e.str());
        } else if (e.type() == json::Value::Type::object) {
            for (const auto& [f, _] : e.members())
                if (f != "type" && f != "encoding") return "mime_types." + k + ": an entry takes type and encoding";
            t.type = std::string(e.get("type"));
            t.encoding = std::string(e.get("encoding"));
        } else {
            return "mime_types." + k + ": a type (\"text/plain; charset=utf-8\") or {\"type\": ..., \"encoding\": \"gzip\"}";
        }
        if (const std::string why = mime_entry_problem(k, t, site); !why.empty()) return "mime_types: " + why;
        const std::string key = mime_key(k);
        auto& table = key[0] == '/' ? out.paths : out.endings;
        if (table.count(key)) return "mime_types: " + key + " is named twice (endings are matched in any case, a leading dot dropped)";
        table.emplace(key, std::move(t));
    }
    return "";
}

ServedType served_type(const MimeTypes* table, std::string_view site_path, std::string_view fs_path) noexcept {
    if (table) {
        if (!table->paths.empty())
            if (const auto it = table->paths.find(site_path); it != table->paths.end()) return {it->second.type, it->second.encoding, it->second.from};
        if (!table->endings.empty()) {
            const std::size_t slash = fs_path.rfind('/');
            const std::string_view name = slash == std::string_view::npos ? fs_path : fs_path.substr(slash + 1);
            // An ending is at most 32 characters, so the name's last 33 hold every one (a hashed build
            // file's long name included); a dot that starts the name is none (a hidden file).
            constexpr std::size_t kTail = 33;
            const bool whole = name.size() <= kTail;
            const std::string_view tail = whole ? name : name.substr(name.size() - kTail);
            char lower[kTail];
            for (std::size_t i = 0; i < tail.size(); ++i) lower[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(tail[i])));
            const std::string_view l(lower, tail.size());
            // The longest ending first: "a.js.gzip" asks js.gzip, then gzip.
            for (std::size_t dot = l.find('.', whole ? 1 : 0); dot != std::string_view::npos; dot = l.find('.', dot + 1))
                if (const auto it = table->endings.find(l.substr(dot + 1)); it != table->endings.end())
                    return {it->second.type, it->second.encoding, it->second.from};
        }
    }
    const MimeInfo b = mime_info(fs_path);
    return {b.type, b.encoding, MimeType::From::builtin};
}

std::string check_login_path(const std::string& p) {
    if (p.empty() || p[0] != '/') return "'" + p.substr(0, 80) + "' must start with '/'";
    if (p.size() > 255) return "'" + p.substr(0, 80) + "...' is longer than 255 characters";
    // PATH?QUERY (2026-10-02 alpha.43 report): Kanboard posts its login to
    // /?controller=AuthController&action=check, Roundcube to /?_task=login, phpBB to
    // /ucp.php?mode=login; the jail matches the query from its start, further parameters may
    // follow. The query's alphabet leaves out what the jail file or the regex would read
    // ('%' is configparser's, quotes and spaces break the parameter, '?' would nest).
    const std::size_t q = p.find('?');
    const std::string path = p.substr(0, q);
    if (path.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/") != std::string::npos)
        return "'" + p + "' holds a character that is not a letter, digit, '.', '_', '-' or '/' in its path";
    if (path.find("//") != std::string::npos || path.find("/../") != std::string::npos || path.ends_with("/..") || path.find("/./") != std::string::npos || path.ends_with("/."))
        return "'" + p + "' must be a normalised path: no '//', no '.' or '..' segments";
    if (q == std::string::npos) {
        if (p == "/") return "'/' is every request, not a login path (a login posted to / with a query is written with it: /?controller=AuthController&action=check)";
        return "";
    }
    const std::string query = p.substr(q + 1);
    if (query.empty()) return "'" + p + "' has a '?' with no query after it";
    if (query.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~/=&+:-") != std::string::npos)
        return "'" + p + "': the query may hold letters, digits and ._~/=&+:- only (no second '?', no '%', spaces or quotes)";
    return "";
}

std::string check_exclude_path(const std::string& p, std::string_view whole_site) {
    if (p.find('?') != std::string::npos) return "'" + p.substr(0, 80) + "' holds a query: a path is matched without its query";
    if (p == "/") return "'/' would exclude the whole site; " + std::string(whole_site);
    return check_login_path(p);
}

std::string check_log_exclude_path(const std::string& p) { return check_exclude_path(p, "access_log = \"off\" writes no access log for it"); }

bool preset_front_controller(const std::string& app) {
    const PhpPreset* p = php_preset(app);
    return p && p->front_controller;
}

std::string front_controller_of(const SiteConfig& site) {
    auto script = [](const std::vector<TryStep>& steps) -> std::string {
        for (const TryStep& s : steps)
            if (s.kind == TryStep::Kind::fallback && s.target.size() > 4 && access::iequal_prefix(std::string_view(s.target).substr(s.target.size() - 4), ".php"))
                return s.target;
        return {};
    };
    if (std::string f = script(site.try_files); !f.empty()) return f;
    for (const LocationConfig& l : site.locations)
        if (std::string f = script(l.try_files); !f.empty()) return f;
    return {};
}

std::string check_log_exclusions(const SiteConfig& site) {
    if (site.access_log_exclude.empty()) return "";
    // `path` lies under `prefix` as core/log_exclude.hpp covers it, in any capitalisation: a jail's
    // path in another case is still the jail's.
    const auto below = [](std::string_view prefix, std::string_view path) {
        if (!access::iequal_prefix(path, prefix)) return false;
        return path.size() == prefix.size() || prefix.back() == '/' || path[prefix.size()] == '/';
    };
    const auto same = [](std::string_view a, std::string_view b) { return a.size() == b.size() && access::iequal_prefix(a, b); };
    // An exact rule covers its path and, for a script, the paths that run it with path info, as the
    // request path does (access::script_of): /adm.php/x runs /adm.php (the alpha.128 report, P2).
    const auto exact_covers = [&](std::string_view rule, std::string_view path) {
        if (!access::iequal_prefix(path, rule)) return false;
        if (path.size() == rule.size()) return true;
        return path[rule.size()] == '/' && rule.size() > 4 && same(rule.substr(rule.size() - 4), ".php");
    };
    std::vector<std::string> login = preset_login_paths(site.app);
    for (const auto& l : site.login_paths)
        if (std::find(login.begin(), login.end(), l) == login.end()) login.push_back(l);
    const std::string front = front_controller_of(site);  // "/index.php" where missing paths are routed to it
    // The scripts a login is also reached through, as the login jail counts it (control/protection.cpp
    // spelling_regex, the alpha.129 report, P1): on a PHP site /index.php before any login path, and alone
    // for a query login on "/" (/index.php?_task=login), whatever the site's try_files; the site's own front
    // controller too.
    std::vector<std::string> fronts;
    if (!front.empty()) fronts.push_back(front);
    if (php_app(site.app) && std::none_of(fronts.begin(), fronts.end(), [&](const std::string& f) { return same(f, "/index.php"); })) fronts.push_back("/index.php");
    const auto is_script = [&](std::string_view f) { return f.size() > 4 && same(f.substr(f.size() - 4), ".php"); };
    for (const std::string& p : site.access_log_exclude) {
        // Through the front controller (the alpha.128 report, P1): /index.php and /index.php/ take every
        // request the application routes, its login form among them.
        if (!front.empty() && (same(p, front) || same(p, front + "/")))
            return "\"" + p + "\" covers the front controller " + front + ", which runs every path the application routes, its login form among them (a request for " +
                   front + "/login runs as /login); exclude the application's paths by their own names";
        for (const std::string& l : login) {
            const std::size_t q = l.find('?');
            const std::string lp(std::string_view(l).substr(0, q));
            // Every form the login is reached in: its path, and each front before it (the front alone for
            // the root). The exclusion covers a form; or lies under one without a query (/login/x); or lies
            // under a .php script's form, any query (PHP runs /ucp.php/x?mode=login and
            // /index.php/x?_task=login as the login itself).
            std::vector<std::pair<std::string, std::string>> forms{{lp, ""}};  // the form, the front it is reached through
            for (const std::string& f : fronts) forms.push_back({lp == "/" ? f : f + lp, f});
            for (const auto& [form, through] : forms) {
                const bool covers = below(p, form);
                if (!covers && !((q == std::string::npos || is_script(form)) && below(form, p))) continue;
                std::string how;
                if (through == front && !through.empty()) how = " through the front controller " + front + " (the application runs " + form + " as " + lp + ")";
                else if (!through.empty())  // what PHP runs there, said as it is (the alpha.130 report, F3e: /index.php/ucp.php is not phpBB's login)
                    how = " as " + form + (q == std::string::npos ? "" : l.substr(q)) + ", which the login jail counts too" +
                          (lp == "/" ? " (PHP runs it as the same login: " + through + " is the directory's index)"
                           : is_script(lp) ? " (the jail takes " + through + " before any login path; PHP runs " + through + " there, with " + lp + " as its path info)"
                                           : " (" + through + " runs with " + lp + " as its path info, which an application routing by path info answers as " + lp + ")");
                return "\"" + p + "\" " + (covers ? "covers" : "lies under") + " the login path " + l + how +
                       " (the fail2ban jail counts attempts there); a login path stays in the access log";
            }
        }
        // An address rule: the rule deciding the path itself (the longest covering it, the rules being
        // sorted longest first; an exact one through exact_covers), and every rule below it; ["any"]
        // reopens, never restricts.
        const AccessRule* restricting = nullptr;
        for (const AccessRule& r : site.access)
            if (r.exact ? exact_covers(r.path, p) : access::covers(r, p)) {
                if (!r.any) restricting = &r;
                break;
            }
        for (const AccessRule& r : site.access)
            if (!restricting && !r.any && below(p, r.path)) restricting = &r;
        if (restricting)
            return "\"" + p + "\" covers paths the address rule on " + restricting->path + " restricts (" +
                   (restricting->report ? "its report lines name the clients" : "the fail2ban jail counts its 403s") + "); a restricted path stays in the logs";
        const AuthRule* protecting = nullptr;
        for (const AuthRule& r : site.auth)
            if (r.exact ? exact_covers(r.path, p) : access::covers(r, p)) {
                if (!r.open) protecting = &r;
                break;
            }
        for (const AuthRule& r : site.auth)
            if (!protecting && !r.open && below(p, r.path)) protecting = &r;
        if (protecting)
            return "\"" + p + "\" covers paths the password rule on " + protecting->path +
                   " protects (the fail2ban jail counts failed passwords by address); a protected path stays in the logs";
    }
    return "";
}

std::string log_directory(const Config& cfg) {
    if (cfg.log.access.empty()) return "/var/log/agensio";
    return fs::path(cfg.log.access).parent_path().string();
}

void set_aside_for_logs(Config& cfg, const Config* running, const std::function<std::string(const SiteConfig&)>& problem) {
    const std::string main_file = cfg.config_path.string();
    const auto in_main = [&](const SiteConfig& s) { return s.source.empty() || s.source == main_file; };
    // The main file's sites one at a time: never the whole file for what lies in the log directory.
    for (std::size_t i = 0; i < cfg.sites.size();) {
        const SiteConfig& s = cfg.sites[i];
        std::string why;
        if (!in_main(s) || s.carried || (why = problem(s)).empty()) {
            ++i;
            continue;
        }
        const std::string name = s.server_names.empty() ? std::string() : s.server_names.front();
        cfg.sites.erase(cfg.sites.begin() + static_cast<std::ptrdiff_t>(i));
        bool carried = false;
        if (running)  // a reload: the version running keeps serving, its log open already
            for (const SiteConfig& r : running->sites)
                if ((r.source.empty() || r.source == running->config_path.string()) && !r.server_names.empty() && r.server_names.front() == name) {
                    cfg.sites.push_back(r);
                    cfg.sites.back().carried = true;
                    carried = true;
                    break;
                }
        cfg.held_back.push_back({main_file, why, carried, false, false, name, true});
    }
    const std::size_t before = cfg.held_back.size();
    set_aside_until_clean(cfg, running, [&](const Config& c) -> std::optional<SiteConflict> {
        for (std::size_t i = 0; i < c.sites.size(); ++i) {
            if (in_main(c.sites[i])) continue;  // judged above
            if (std::string why = problem(c.sites[i]); !why.empty()) return SiteConflict{i, SiteConflict::npos, std::move(why)};
        }
        return std::nullopt;
    });
    for (std::size_t i = before; i < cfg.held_back.size(); ++i) cfg.held_back[i].log = true;  // each set aside here for its log alone
}

std::vector<std::string> isolate_log_paths(Config& cfg, const Config* running, const std::function<bool(const std::string&)>& kept) {
#ifndef _WIN32
    const std::string dir = log_directory(cfg);
    const auto open_already = [&](const std::string& path) { return kept && kept(path); };
    LogPlacement where{dir, -1, -1};
    {
        unsigned uid = 0, gid = 0;
        if (!cfg.user.empty() && system_facts().user(cfg.user, uid, gid)) where.uid = static_cast<long>(uid);
    }
    // The probe judges what the start, as root, would open, so a missing log is fine. A reload runs as the
    // server's account: one it would create where that account may not write it cannot open (the reload's
    // EACCES, with root's install line), so validate says so too. A missing directory is the probe's.
    const auto judge = [&](const std::string& path) {
        if (std::string why = probe_below_log_dir(where, path); !why.empty() || !kept || ::geteuid() == 0) return why;
        struct stat st {};
        if (::lstat(path.c_str(), &st) == 0) return std::string();  // there: the probe judged it
        const std::string parent = fs::path(path).parent_path().string();
        if (::access(parent.c_str(), W_OK) == 0 || errno != EACCES) return std::string();
        return path + ": " + std::strerror(EACCES) + " (this account cannot create it in " + parent + "; a restart, as root, creates it)";
    };
    std::vector<std::string> fatal;
    for (const auto& [key, path] : {std::pair<const char*, std::string>{"[log] access", cfg.log.access}, {"[log] error", cfg.log.error}, {"[control] audit", cfg.control.audit}})
        if (below_log_dir(dir, path) && !open_already(path))
            if (const std::string why = judge(path); !why.empty())
                fatal.push_back(std::string(kept ? "the reload cannot open " : "the start cannot open ") + key + " " + path + ": " + why);
    if (!fatal.empty()) return fatal;
    std::map<std::string, std::string> judged;  // a log path -> the probe's answer, once per file
    set_aside_for_logs(cfg, running, [&](const SiteConfig& site) -> std::string {
        if (site.access_log.empty() || site.access_log == cfg.log.access || !below_log_dir(dir, site.access_log) || site.server_names.empty() ||
            open_already(site.access_log))
            return {};
        auto it = judged.find(site.access_log);
        if (it == judged.end()) it = judged.emplace(site.access_log, judge(site.access_log)).first;
        return it->second.empty() ? std::string() : "cannot open the access log of " + site.server_names.front() + ": " + it->second;
    });
#else
    (void)cfg;
    (void)running;
    (void)kept;
#endif
    return {};
}

bool site_log_name(const std::string& path, const Config& cfg, std::string* name) {
    const std::string sites = log_directory(cfg) + "/sites/";
    if (path.size() <= sites.size() || path.compare(0, sites.size(), sites) != 0) return false;
    const std::string rest = path.substr(sites.size());
    if (rest.find('/') != std::string::npos || rest.size() <= 4 || !rest.ends_with(".log")) return false;
    if (name) *name = rest.substr(0, rest.size() - 4);
    return true;
}

std::string site_log_problem(const std::string& log, const Config& cfg, bool owner_file) {
    if (log.empty() || log == cfg.log.access) return "";  // none, or the shared file every site may write
    const std::string dir = log_directory(cfg);
    std::string name;
    if (site_log_name(log, cfg, &name)) {
        // The form every file may name; the name a domain's: what logrotate's glob and the retention read.
        bool plain = !name.empty() && name.size() <= 253 && name.front() != '.';
        for (const char c : name)
            plain = plain && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-');
        if (!plain)
            return "\"" + log + "\": a site log in " + dir + "/sites/ is named <name>.log, <name> of letters, digits, '.', '_' and '-' (a domain), not starting with '.'";
        return "";
    }
    if (owner_file) return "";  // root's word, as nginx's and Apache's configuration: any path; its directory is root's to own
    return "\"" + log + "\": a site file the server's account can change names its access log in " + dir + "/sites/ only, as " + dir +
           "/sites/<name>.log (what site-create gives a site), or [log] access, or \"off\"; a log elsewhere is named in the main file, or in a file of its "
           "owner's in a folder that nobody else can change (docs/configuration.md 8c)";
}

std::vector<std::string> app_presets() {
    std::vector<std::string> out{"static"};
    for (const auto& p : kPhpPresets) out.emplace_back(p.name);
    out.emplace_back("proxy");
    out.emplace_back("rails");
    out.emplace_back("redmine");
    out.emplace_back("django");
    out.emplace_back("wagtail");
    out.emplace_back("node");
    out.emplace_back("laravel-rust");
    out.emplace_back("laravel-go");
    return out;
}

SiteConfig control_site() {
    SiteConfig site;
    site.server_names = {"*"};
    site.is_default = true;
    site.root = "/";
    LocationConfig loc;
    loc.path = "/";
    loc.root = "/";
    loc.handler = "control";
    loc.kind = HandlerKind::control;
    loc.methods = kStaticMethods | method_bit(Method::post) | method_bit(Method::put);
    loc.allow = "GET, HEAD, POST, PUT, OPTIONS";
    site.locations.push_back(std::move(loc));
    finalize_site(site);  // the control site never compresses: its answers are the administrator's own
    return site;
}

// [[site.redirect]] rules sent as JSON (alpha.83): the loader's own parse and checks (config.hpp).
std::string load_redirect_rules(const json::Value& rules, SiteConfig& site) {
    if (!rules.is_array()) return "redirects must be a list of rules: [{\"from\": \"/old\", \"to\": \"/new\", \"status\": 301}] ([] for none)";
    // The rules as the TOML tables a site file holds, so the loader's own parse and checks judge them.
    toml::array arr;
    for (const auto& r : rules.items()) {
        if (!r.is_object()) return "each redirect is an object: {\"from\": \"/old\", \"to\": \"/new\", \"status\": 301}";
        toml::table t;
        for (const auto& [k, v] : r.members()) {
            if (v.is_string()) t.insert(k, std::string(v.str()));
            else if (v.type() == json::Value::Type::number) t.insert(k, static_cast<std::int64_t>(v.num()));
            else return "redirect field '" + k + "' must be a string or a number";
        }
        arr.push_back(std::move(t));
    }
    site.redirects = {};
    site.redirects_all = false;
    site.redirect_notes.clear();
    try {
        parse_redirects(arr, site, "redirects");
        check_redirects(site, "redirects");
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

// [[site.rewrite]] rules sent as JSON (docs/design-rewrite.md 8): the loader's own parse and checks (config.hpp).
std::string load_rewrite_rules(const json::Value& rules, SiteConfig& site, std::size_t max_header_size, bool check) {
    static constexpr std::string_view kExample = "{\"from\": \"^/product/(\\\\d+)$\", \"match\": \"regex\", \"to\": \"/index.php?id=$1\"}";
    if (!rules.is_array()) return "rewrites must be a list of rules: [" + std::string(kExample) + "] ([] for none)";
    // The rules as the TOML tables a site file holds, so the loader's own parse and checks judge them.
    toml::array arr;
    for (const auto& r : rules.items()) {
        if (!r.is_object()) return "each rewrite rule is an object: " + std::string(kExample);
        toml::table t;
        for (const auto& [k, v] : r.members()) {
            if (!v.is_string()) return "rewrite field '" + k + "' must be a text, as every value of [[site.rewrite]] is";
            t.insert(k, std::string(v.str()));
        }
        arr.push_back(std::move(t));
    }
    site.rewrite_specs.clear();
    site.rewrites.reset();
    site.rewrite_always = site.rewrite_no_file = false;
    site.rewrite_notes.clear();
    if (arr.empty()) return "";
    Config scratch;  // a load of its own: nothing compiled is shared with the running configuration
    scratch.max_header_size = max_header_size;
    try {
        parse_rewrites(arr, site, scratch, "rewrites");
        if (check) check_rewrites(site, scratch, "rewrites");
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

// A site's own response_compression sent as JSON (site_update, docs/design-compression.md 9): the
// loader's own parse of the same fields as a table, over the main file's (config.hpp).
std::string load_site_compression(const json::Value& own, const CompressionConfig& server, SiteConfig& site) {
    if (!own.is_object()) return "response_compression must be true, false, an object of its fields or null";
    toml::table tt;
    for (const auto& [k, v] : own.members()) {
        if (v.type() == json::Value::Type::boolean) {
            tt.insert(k, v.boolean());
        } else if (v.is_array()) {
            toml::array list;
            for (const auto& e : v.items()) {
                if (!e.is_string()) return "response_compression." + k + " must be a list of strings";
                list.push_back(std::string(e.str()));
            }
            tt.insert(k, std::move(list));
        } else {  // what the field takes, by its kind (the alpha.119 report: "enabled must be ... a list of strings")
            const bool list = k == "codings" || k == "exclude_paths" || k == "extra_types";
            return "response_compression." + k + (list ? " must be a list of strings" : " must be true or false") + ", or null for the main file's";
        }
    }
    site.compression = server;
    site.compression.own = 0;
    try {
        check_keys(tt, {"response_compression = {}"}, {}, "response_compression");
        parse_compression_fields(tt, site.compression, "response_compression", true);
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

namespace {

// One kind of answer's decisions (2xx and 304, or any other) for the rules that cover a path, given as
// steps from the broadest to the most specific, each the rules of one path: a later step's decision
// replaces an earlier one's, and within a step the ones naming the served file's ending come after the
// ones without endings. The security baseline's rules, all at "/", come last of that path's and decide
// only what no written rule there does (docs/headers.md 4.2).
HeaderSet decide_fields(const std::vector<HeaderRule>& rules, const std::vector<std::vector<std::uint16_t>>& steps, bool success, const std::string* ending) {
    HeaderSet hs;
    auto decide = [&](std::uint16_t rule, const std::string& name, FieldDecision::Verb verb, const std::string& value) {
        FieldDecision* d = nullptr;
        for (auto& f : hs.fields)
            if (Headers::iequals(f.name, name)) d = &f;
        if (d && rules[rule].baseline && !rules[d->rule].baseline) return;
        if (!d) d = &hs.fields.emplace_back();
        d->name = name;
        d->verb = verb;
        d->value = value;
        d->cache_control = Headers::iequals(name, "cache-control");
        d->expires = Headers::iequals(name, "expires");
        d->cache_field = d->cache_control || private_cache::shared_only_field(name);
        d->own_only = rules[rule].own_only;
        // What the value says to caches (docs/headers.md 2.4): a field only shared caches read gives a
        // lifetime unless it restricts (Edge-Control's own syntax included), Expires unless it is 0. An
        // Expires value is a date (RFC 9111 5.3) and restricts nothing: until 0.1.0-alpha.151 it was
        // read as directives, so `Expires: no-cache` covered an application's no-cache and went out
        // over it (fuzz_response_headers).
        d->restricts = verb == FieldDecision::Verb::remove || d->expires ? 0 : private_cache::restrictions(value, false);
        d->lifetime = verb != FieldDecision::Verb::remove && (d->cache_control ? private_cache::shared_lifetime(value)
                                                              : d->cache_field ? d->restricts == 0
                                                                               : d->expires && value != "0");
        d->private_value.clear();
        if (d->lifetime && d->cache_control) {
            std::string kept;
            private_cache::keep_directives(value, kept);
            d->private_value = kept.empty() ? "private" : "private, " + kept;
        }
        d->rule = rule;
    };
    for (const auto& step : steps)
        for (const bool baseline : {false, true})
            for (const bool by_ending : {false, true})
                for (const std::uint16_t i : step) {
                    const HeaderRule& r = rules[i];
                    if (r.baseline != baseline || (!success && r.success_only) || r.endings.empty() == by_ending) continue;
                    if (by_ending && (!ending || std::none_of(r.endings.begin(), r.endings.end(),
                                                              [&](const std::string& e) { return response_rules::ending_within(e, *ending); })))
                        continue;
                    for (const auto& [name, value] : r.set) decide(i, name, FieldDecision::Verb::set, value);
                    for (const auto& [name, value] : r.fallback) decide(i, name, FieldDecision::Verb::fallback, value);
                    for (const auto& name : r.remove) decide(i, name, FieldDecision::Verb::remove, "");
                }
    for (const auto& f : hs.fields) {
        hs.cache_watch = hs.cache_watch || f.cache_field || f.expires || f.lifetime;
        if (f.verb != FieldDecision::Verb::remove) hs.h1.append(f.name).append(": ").append(f.value).append("\r\n");
    }
    return hs;
}

// Access-Control-Allow-Origin: * with credentials, which browsers refuse.
bool any_origin_with_credentials(const HeaderSet& hs) {
    bool any = false, credentials = false;
    for (const auto& f : hs.fields) {
        if (f.verb == FieldDecision::Verb::remove) continue;
        any = any || (Headers::iequals(f.name, "access-control-allow-origin") && f.value == "*");
        credentials = credentials || (Headers::iequals(f.name, "access-control-allow-credentials") && to_lower(f.value) == "true");
    }
    return any && credentials;
}

// Whether `rule` decides a field of one of the node's sets.
bool decides(const HeaderNode& node, std::uint16_t rule) {
    auto in = [&](const HeaderSet& hs) { return std::any_of(hs.fields.begin(), hs.fields.end(), [&](const FieldDecision& f) { return f.rule == rule; }); };
    return in(node.success) || in(node.other) ||
           std::any_of(node.by_ending.begin(), node.by_ending.end(), [&](const EndingSets& e) { return in(e.success) || in(e.other); });
}

}  // namespace

// Per field, the most specific rule naming it (docs/headers.md 2.2): one node per rule path, with
// what a successful answer and any other one get there. A prefix node takes its ancestors' fields
// (the prefix rules covering its path, shortest first) and then its own; an exact node the prefix
// fields of its own path too, then its own; an `always` rule decides every answer, a `success` one
// only 2xx and 304, so on an error the next rule naming the field decides. The patterns that match
// a path come between its prefix rules and its exact one, the last written first, so the first
// written decides: a variant of the node for each set of them that decides something there.
void build_response_headers(SiteConfig& site, const std::string& where) {
    ResponseRules& rr = site.response_headers;
    rr.nodes.clear();
    rr.variants.clear();
    rr.first = {};
    rr.endings = false;
    using response_rules::same_path;
    struct Place {  // a rule path and the rules written for it
        const std::string* path;
        bool exact;
        std::vector<std::uint16_t> rules;
    };
    struct Pattern {
        std::uint16_t rule;
        std::string lead;  // what every path it takes begins with
    };
    std::vector<Place> places;
    std::vector<Pattern> patterns;
    for (std::size_t i = 0; i < rr.rules.size(); ++i) {
        const HeaderRule& r = rr.rules[i];
        const auto id = static_cast<std::uint16_t>(i);
        rr.endings = rr.endings || !r.endings.empty();
        if (r.regex) {
            patterns.push_back({id, r.pattern.lead("/", rewrite::path_bytes()).bytes});
            continue;
        }
        auto at = std::find_if(places.begin(), places.end(), [&](const Place& p) { return p.exact == r.exact && same_path(*p.path, r.path); });
        if (at == places.end()) at = places.insert(places.end(), Place{&r.path, r.exact, {}});
        at->rules.push_back(id);
    }
    static const std::string root = "/";  // a path no prefix rule covers starts here when a pattern may take it
    if (!patterns.empty() && std::none_of(places.begin(), places.end(), [](const Place& p) { return !p.exact && *p.path == root; }))
        places.push_back({&root, false, {}});
    for (const Place& place : places) {
        std::vector<const Place*> broader;  // the prefix rules covering this path, an exact path's own among them
        for (const Place& p : places)
            if (&p != &place && !p.exact && response_rules::covers(*p.path, false, *place.path)) broader.push_back(&p);
        std::sort(broader.begin(), broader.end(), [](const Place* a, const Place* b) { return a->path->size() < b->path->size(); });
        // The node of this path for the paths these patterns match (`matched`, in the order written).
        auto node_of = [&](const std::vector<std::uint16_t>& matched) {
            std::vector<std::vector<std::uint16_t>> steps;
            for (const Place* p : broader) steps.push_back(p->rules);
            if (!place.exact) steps.push_back(place.rules);
            for (auto m = matched.rbegin(); m != matched.rend(); ++m) steps.push_back({*m});
            if (place.exact) steps.push_back(place.rules);
            std::vector<std::string> endings;  // every ending a rule of these steps names
            for (const auto& step : steps)
                for (const std::uint16_t i : step)
                    for (const std::string& e : rr.rules[i].endings)
                        if (std::find(endings.begin(), endings.end(), e) == endings.end()) endings.push_back(e);
            std::stable_sort(endings.begin(), endings.end(), [](const std::string& a, const std::string& b) { return a.size() > b.size(); });
            auto sets = [&](HeaderSet& success, HeaderSet& other, const std::string* ending) {
                success = decide_fields(rr.rules, steps, true, ending);
                other = decide_fields(rr.rules, steps, false, ending);
                if (any_origin_with_credentials(success) || any_origin_with_credentials(other))
                    fail(where + ": the response_headers rules for " + (matched.empty() ? *place.path : rr.rules[matched.front()].path) +
                         (ending ? " (." + *ending + " files)" : std::string()) +
                         " send Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true, which browsers refuse; name the one origin that "
                         "may send credentials");
            };
            HeaderNode node;
            node.path = *place.path;
            node.exact = place.exact;
            sets(node.success, node.other, nullptr);
            for (const std::string& e : endings) {
                EndingSets es;
                es.ending = e;
                sets(es.success, es.other, &e);
                node.by_ending.push_back(std::move(es));
            }
            return node;
        };
        // Whether a path that comes to this node can match the pattern, read off what the pattern's paths
        // begin with: not where that differs from the node's path (which takes any case), and not where a
        // deeper prefix rule covers it, whose node those paths come to instead.
        auto may_match = [&](const Pattern& p) {
            const std::size_t both = std::min(p.lead.size(), place.path->size());
            if (!response_rules::iequal_prefix(std::string_view(p.lead).substr(0, both), std::string_view(*place.path).substr(0, both))) return false;
            return place.exact || std::none_of(places.begin(), places.end(), [&](const Place& d) {
                       return !d.exact && d.path->size() > place.path->size() && p.lead.size() > d.path->size() && response_rules::covers(*d.path, false, p.lead);
                   });
        };
        // The patterns written from `next` on that decide something beyond the ones that matched, each
        // with the node to take once it matches too.
        auto steps_of = [&](auto& self, std::size_t next, const std::vector<std::uint16_t>& matched) -> std::vector<PatternStep> {
            std::vector<PatternStep> out;
            for (std::size_t i = next; i < patterns.size(); ++i) {
                if (!may_match(patterns[i])) continue;
                std::vector<std::uint16_t> with = matched;
                with.push_back(patterns[i].rule);
                HeaderNode node = node_of(with);
                if (!decides(node, patterns[i].rule)) continue;
                if (rr.variants.size() >= 1024)
                    fail(where + ": the response_headers patterns (match = \"regex\") and the site's other rules combine in more than 1,024 ways, each worked "
                                 "out when the configuration loads: begin each pattern with the directory it is for ('^/assets/.+$'), or name more fields in "
                                 "one rule");
                const auto variant = static_cast<std::uint32_t>(rr.variants.size());
                rr.variants.push_back(std::move(node));
                std::vector<PatternStep> after = self(self, i + 1, with);
                rr.variants[variant].patterns = std::move(after);
                out.push_back({rr.rules[patterns[i].rule].pattern, variant});
            }
            return out;
        };
        HeaderNode node = node_of({});
        node.patterns = steps_of(steps_of, 0, {});
        rr.nodes.push_back(std::move(node));
    }
    // Longest path first; at one path the exact node first: lookup takes the first that covers.
    std::stable_sort(rr.nodes.begin(), rr.nodes.end(), [](const HeaderNode& a, const HeaderNode& b) {
        if (a.path.size() != b.path.size()) return a.path.size() > b.path.size();
        return a.exact && !b.exact;
    });
    for (const HeaderNode& nd : rr.nodes)
        if (!(nd.path.size() == 1 && !nd.exact)) access::mark_first(rr.first, response_rules::first_byte(nd.path));
}

std::string offered_response_field(std::string_view name) {
    for (const std::string_view f : {"X-Frame-Options", "Content-Security-Policy", "Permissions-Policy", "X-Content-Type-Options"})
        if (Headers::iequals(f, name)) return std::string(f);
    return {};
}

// [[site.response_headers]] rules sent as JSON (path_check's preview, docs/headers.md 7): the tables a
// site file holds, judged by the loader's own parse and checks, endings included.
std::string load_response_header_rules(const json::Value& rules, SiteConfig& site) {
    if (!rules.is_array())
        return "response_headers must be a list of rules: [{\"path\": \"/\", \"set\": {\"X-Frame-Options\": \"SAMEORIGIN\"}}] ([] for none)";
    toml::array arr;
    for (const auto& r : rules.items()) {
        if (!r.is_object()) return "each response_headers rule is an object: {\"path\": \"/\", \"set\": {\"Referrer-Policy\": \"no-referrer\"}}";
        toml::table t;
        for (const auto& [k, v] : r.members()) {
            if (v.is_string()) {
                t.insert(k, std::string(v.str()));
            } else if (v.is_object()) {
                toml::table fields;
                for (const auto& [name, value] : v.members()) {
                    if (!value.is_string()) return "response_headers field '" + k + "." + name + "' must be a string";
                    fields.insert(name, std::string(value.str()));
                }
                t.insert(k, std::move(fields));
            } else if (v.is_array()) {
                toml::array list;
                for (const auto& e : v.items()) {
                    if (!e.is_string()) return "response_headers field '" + k + "' must be a list of strings";
                    list.push_back(std::string(e.str()));
                }
                t.insert(k, std::move(list));
            } else {
                return "response_headers field '" + k + "' must be a string, an object of fields or a list";
            }
        }
        arr.push_back(std::move(t));
    }
    site.response_headers = {};
    site.header_notes.clear();
    toml::table holder;
    holder.insert("response_headers", std::move(arr));
    try {
        const toml::table& rules_table = holder;
        parse_response_headers(rules_table["response_headers"], site, "response_headers", nullptr);
        check_header_endings(site, "response_headers");
        add_given_rules(site, "response_headers");
        build_response_headers(site, "response_headers");
        note_cache_over_fallback(site);
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

std::string nearest_name(std::string_view key, const std::vector<std::string_view>& known) {
    const std::size_t limit = std::max<std::size_t>(2, key.size() / 3);
    std::string_view nearest;
    std::size_t best = key.size();
    for (const auto k : known) {
        // Two names differ by at least their lengths' difference; and a name out of a request may be long.
        if (key.size() > k.size() + limit) continue;
        if (const std::size_t d = edit_distance(key, k); d < best) {
            best = d;
            nearest = k;
        }
    }
    return !nearest.empty() && best <= limit ? std::string(nearest) : std::string();
}

}  // namespace agensio
