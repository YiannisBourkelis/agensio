#include "services/certificates.hpp"

#include "control/sites.hpp"
#include "core/host.hpp"
#include "file.hpp"
#include "services/accounts.hpp"
#include "services/acme.hpp"
#include "services/pools.hpp"
#include "services/root_paths.hpp"

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <chrono>
#include <filesystem>
#include <optional>
#include <set>
#include <stdexcept>

#ifdef AGENSIO_HAS_TLS
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#endif

namespace agensio {

// The first five and how many more: a certificate may name a hundred.
static std::string first_names(const std::vector<std::string>& names) {
    std::string out;
    for (std::size_t i = 0; i < names.size() && i < 5; ++i) out += (i ? ", " : "") + names[i];
    return names.size() > 5 ? out + " and " + std::to_string(names.size() - 5) + " more" : out;
}

std::string certificate_gap(const std::vector<std::string>& server_names, const std::vector<std::string>& certificate) {
    CertNames covered;
    std::vector<std::string> named, missing;
    for (const auto& n : certificate) {
        covered.add(n);
        // Said only in the form of a host name or an address: the text goes to a log and a terminal.
        asio::error_code ec;
        asio::ip::make_address(n, ec);
        if (!ec || valid_host_name(n.starts_with("*.") ? std::string_view(n).substr(2) : std::string_view(n))) named.push_back(n);
    }
    for (const auto& n : server_names) {
        const bool bare_v6 = n.find(':') != std::string::npos && n.front() != '[';  // a Host writes it in brackets
        if (n != "*" && !covered.covers(bare_v6 ? "[" + n + "]" : n)) missing.push_back(n);
    }
    if (missing.empty()) return "";
    return "does not name " + first_names(missing) + ", so " + (missing.size() == 1 ? "its" : "their") +
           " visitors get a certificate error and then 421; it names " + (named.empty() ? "no host" : first_names(named));
}

CertificateDates certificate_dates(std::time_t not_before, std::time_t not_after, std::time_t now, std::string_view automatic, bool file) {
    const std::string or_automatic = ", or " + std::string(automatic);
    if (now < not_before)
        return {"certificate_not_yet_valid", "is not valid before " + control::utc_minute(not_before) + ", so visitors get a certificate error until then" +
                                                 (file ? ", unless the server already serves a valid one from these files, which it keeps until that day" : ""),
                "use the previous certificate until then" + or_automatic + "; if that time has passed, the server's clock is wrong"};
    if (now > not_after)
        return {"certificate_expired", "expired on " + control::utc_minute(not_after) + ", so visitors get a certificate error", "put the renewed one in its place" + or_automatic};
    return {};
}

CertificateDates certificate_waiting(std::time_t next_first, std::time_t served_first, std::time_t served_last, std::time_t now) {
    if (now >= next_first || now < served_first || now > served_last) return {};
    const std::string text = "on disk is not valid before " + control::utc_minute(next_first) + ", so the server keeps the one it serves, valid until " +
                             control::utc_minute(served_last);
    if (served_last < next_first)
        return {"certificate_waiting", text + ": from then to the first day of the new one visitors get a certificate error",
                "use a certificate that is valid before " + control::utc_minute(served_last) + ", or tls = \"auto\""};
    return {"certificate_waiting", text + ", and loads the new one on its first day", "nothing to do; if that day has passed, the server's clock is wrong"};
}

#ifdef AGENSIO_HAS_TLS
namespace {
template <class T, void (*Free)(T*)>
struct Freed {
    void operator()(T* p) const noexcept { Free(p); }
};
using X509Ptr = std::unique_ptr<X509, Freed<X509, X509_free>>;
using KeyPtr = std::unique_ptr<EVP_PKEY, Freed<EVP_PKEY, EVP_PKEY_free>>;
using BioPtr = std::unique_ptr<BIO, Freed<BIO, BIO_free_all>>;

// The certificate of `pem` and the ones behind it into the context, where SSL_CTX_use_certificate_chain_file puts a file's
// (keep_certificate reads them there); false with OpenSSL's error. Nobody is asked for a password at a terminal.
bool use_chain(SSL_CTX* to, std::string_view pem) {
    const auto no_password = [](char*, int, int, void*) { return -1; };
    ERR_clear_error();
    const BioPtr in(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    const X509Ptr leaf(in ? PEM_read_bio_X509_AUX(in.get(), nullptr, no_password, nullptr) : nullptr);
    if (!leaf || SSL_CTX_use_certificate(to, leaf.get()) != 1) return false;
    for (;;) {
        const X509Ptr next(PEM_read_bio_X509(in.get(), nullptr, no_password, nullptr));
        if (!next) break;
        if (SSL_CTX_add1_chain_cert(to, next.get()) != 1) return false;
    }
    const auto end = ERR_peek_last_error();
    if (ERR_GET_LIB(end) != ERR_LIB_PEM || ERR_GET_REASON(end) != PEM_R_NO_START_LINE) return false;
    ERR_clear_error();
    return true;
}

// A file of a pair, read without waiting (a pipe in its place would hold the worker that looks each hour); false and why. An
// automatic pair lies in a folder of the server's account, where root follows no link.
bool read_pem(const TlsConfig& t, const std::filesystem::path& file, std::string& text, std::string& why) {
    constexpr std::size_t kMax = 1024 * 1024;
#ifndef _WIN32
    if (t.automatic && ::geteuid() == 0) {
        const rootpath::Fd dir = rootpath::open_dir(file.parent_path(), false, why);
        const rootpath::Fd in = dir ? rootpath::open_file(dir, file.filename().string(), O_RDONLY, why) : rootpath::Fd();
        if (in && rootpath::read_text(in, kMax, text)) return true;
        if (why.empty()) why = in ? "it cannot be read, or is longer than 1 MB" : "there is no such file";
        return false;
    }
#endif
    errno = 0;
    if (read_regular_file(file.string(), kMax, text)) return true;
    why = errno != 0 ? std::strerror(errno) : "it is no regular file";
    return false;
}
}  // namespace

std::shared_ptr<asio::ssl::context> load_certificate_pair(const TlsConfig& t, std::string& error) {
    auto ctx = std::make_shared<asio::ssl::context>(asio::ssl::context::tls_server);
    // A key with a password is never asked for at a terminal: `-t` there waited for somebody to type it, and a start as a
    // service has nobody.
    bool asked = false;
    SSL_CTX_set_default_passwd_cb(ctx->native_handle(), [](char*, int, int, void* told) {
        if (told) *static_cast<bool*>(told) = true;
        return -1;
    });
    SSL_CTX_set_default_passwd_cb_userdata(ctx->native_handle(), &asked);
    asio::error_code ec;
    std::string pem, why;
    if (read_pem(t, t.cert, pem, why) && !use_chain(ctx->native_handle(), pem))
        why = asio::error_code(static_cast<int>(ERR_get_error()), asio::error::get_ssl_category()).message();
    if (!why.empty()) error = "certificate " + t.cert.string() + ": " + why;
    else {
        if (read_pem(t, t.key, pem, why)) ctx->use_private_key(asio::buffer(pem), asio::ssl::context::pem, ec);  // also checks it is the certificate's key
        if (ec) why = ec.message();
        if (asked) why = "it has a password, which nobody types when a server starts; `openssl pkey -in KEY -out NEW` writes it without one";
        if (!why.empty()) error = "key " + t.key.string() + ": " + why;
        OPENSSL_cleanse(pem.data(), pem.size());
    }
    SSL_CTX_set_default_passwd_cb_userdata(ctx->native_handle(), nullptr);
    if (why.empty()) return ctx;
    ERR_clear_error();
    return nullptr;
}

std::string server_lacks(const Config& cfg, const TlsConfig& t) {
    std::string out;
    const HostFacts facts = system_facts();
    for (const auto& file : {t.cert.string(), t.key.string()}) {
        std::string fix;
        if (const std::string why = server_read_problem(cfg, facts, file, fix); !why.empty())
            out += " (" + cfg.user + ", the account the server runs as, cannot read " + file + ": " + why + "; fix: " + fix + ")";
    }
    return out;
}

void isolate_certificates(Config& cfg, const Config* running, CertificateSet& out, const CertificateSet* previous,
                          const std::function<std::shared_ptr<asio::ssl::context>(const TlsConfig&, std::string&)>& load,
                          std::vector<std::string>& kept) {
    std::map<std::string, std::string> before;
    for (const auto& h : cfg.held_back) before[h.file] = h.error;
    // A start and `-t` load as root. What a site file of the server's own account names is read as that account all the same, or
    // whoever has the account would have root load any key of the machine for them. Never while a server runs (`running`): the
    // account is the whole process's, its workers' too.
#ifndef _WIN32
    const bool root = ::geteuid() == 0 && !cfg.user.empty() && !running;
#else
    const bool root = false;
#endif
    std::set<std::string> readable;  // the pairs that account has been seen to load
    set_aside_until_clean(cfg, running, [&](const Config& c) -> std::optional<SiteConflict> {
        for (std::size_t i = 0; i < c.sites.size(); ++i) {
            const SiteConfig& site = c.sites[i];
            if (!site.tls) continue;
            const std::string pair = site.tls->cert.string() + '\n' + site.tls->key.string();
            const bool as_server = root && named_by_server(site);
            if (out.contains(pair) && (!as_server || readable.contains(pair))) continue;
            std::string error;
            std::shared_ptr<asio::ssl::context> ctx;
            {
                std::optional<accounts::Acting> as;
                if (as_server) as.emplace(cfg.user, server_account(cfg, system_facts()).gid);
                const int refused = errno;
                if (as && !*as)
                    error = accounts::user_named(cfg.user) ? "root could not take the account " + cfg.user + " to read it: " + std::strerror(refused)
                                                           : "the account " + cfg.user + " does not exist";
                else ctx = load(*site.tls, error);
            }
            if (ctx) {
                if (as_server) readable.insert(pair);
                out.emplace(pair, std::move(ctx));
                continue;
            }
            error += server_lacks(cfg, *site.tls);  // looked at as root where this is root: the account sees the first closed folder only
            if (as_server) error += "; " + site.source + " is " + cfg.user + "'s to change, so what it names is read as that account at a start too: give it that file only when it is this site's own";
            // A carried version (its file set aside, or set aside right here) keeps what the
            // running generation loaded from the same files.
            if (site.carried && previous)
                if (auto p = previous->find(pair); p != previous->end()) {
                    out.emplace(pair, p->second);
                    kept.push_back("site " + site.server_names.front() + ": " + error + "; the certificate loaded before keeps serving");
                    continue;
                }
            return SiteConflict{i, SiteConflict::npos, "site " + site.server_names.front() + ": the certificate could not be loaded: " + error};
        }
        return std::nullopt;
    });
    for (auto& h : cfg.held_back)  // what this step set aside, so validate and health can say it was the certificate
        if (auto b = before.find(h.file); b == before.end() || b->second != h.error) h.certificate = true;
    if (cfg.sites.empty()) {
        std::string why;
        for (const auto& h : cfg.held_back) why += "\n  " + h.file + ": " + h.error;
        throw std::runtime_error(cfg.config_path.string() + ": no site could be loaded; every site file was set aside:" + why);
    }
}

std::vector<AccessNotice> certificate_notices(const Config& cfg, const CertificateSet& loaded, bool file) {
    std::vector<AccessNotice> out;
    const std::time_t now = std::time(nullptr);
    for (const auto& s : cfg.sites) {
        if (!s.tls || s.tls->automatic) continue;
        const auto at = loaded.find(s.tls->cert.string() + '\n' + s.tls->key.string());
        const X509* cert = at == loaded.end() || !at->second ? nullptr : SSL_CTX_get0_certificate(at->second->native_handle());
        if (!cert) continue;  // not loaded here, or not read (check_certificates)
        const std::string& name = s.server_names.front();
        acme::CertInfo info;
        std::string error;
        const bool dated = acme::certificate_info_of(cert, info, error);  // the names it reads either way
        if (const std::string gap = certificate_gap(s.server_names, info.names); !gap.empty())
            out.push_back({"certificate_names_missing", "warning", name, "site " + name + ": the certificate " + gap, kCertificateNamesFix});
        if (!dated) continue;
        using std::chrono::system_clock;
        if (CertificateDates d = certificate_dates(system_clock::to_time_t(info.not_before), system_clock::to_time_t(info.not_after), now, "tls = \"auto\"", file); *d.code)
            out.push_back({d.code, "warning", name, "site " + name + ": the certificate " + d.text, std::move(d.fix)});
    }
    return out;
}

namespace {
constexpr std::string_view kKeptPrefix = "certificate-";
constexpr std::size_t kKeptMax = 1024 * 1024;

// The text of a kept copy, "" when it is not one the server's account wrote for itself.
std::string kept_text(const Config& cfg, const std::filesystem::path& path) {
    std::string text;
#ifndef _WIN32
    unsigned owner = ::geteuid(), gid = 0;
    if (owner == 0 && !cfg.user.empty() && !system_facts().user(cfg.user, owner, gid)) return text;
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return text;
    struct stat st {};
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == owner && (st.st_mode & 077) == 0 &&
        static_cast<std::size_t>(st.st_size) <= kKeptMax) {
        text.resize(static_cast<std::size_t>(st.st_size));
        std::size_t have = 0;
        for (ssize_t n = 1; have < text.size() && n > 0; have += n > 0 ? static_cast<std::size_t>(n) : 0) n = ::read(fd, text.data() + have, text.size() - have);
        text.resize(have);
    }
    ::close(fd);
#else
    (void)cfg;
    (void)path;
#endif
    return text;
}
}  // namespace

std::filesystem::path kept_certificate_path(const Config& cfg, const TlsConfig& t) {
    const std::string pair = t.cert.string() + '\n' + t.key.string();
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned len = 0;
    std::string name(kKeptPrefix);
    if (EVP_Digest(pair.data(), pair.size(), md, &len, EVP_sha256(), nullptr) == 1)
        for (unsigned i = 0; i < 16; ++i)
            for (const int half : {md[i] >> 4, md[i] & 15}) name += "0123456789abcdef"[half];
    return served_record(cfg).parent_path() / (name + ".pem");
}

std::string keep_certificate(const Config& cfg, const TlsConfig& t, asio::ssl::context& served) {
    SSL_CTX* const from = served.native_handle();
    const std::filesystem::path path = kept_certificate_path(cfg, t);
    const BioPtr out(BIO_new(BIO_s_mem()));
    STACK_OF(X509)* chain = nullptr;
    SSL_CTX_get0_chain_certs(from, &chain);
    bool ok = out && BIO_puts(out.get(), "# agensio: served until the certificate on disk is valid, then removed (docs/tls.md 3.1)\n") > 0 &&
              PEM_write_bio_X509(out.get(), SSL_CTX_get0_certificate(from)) == 1;
    for (int i = 0; ok && i < sk_X509_num(chain); ++i) ok = PEM_write_bio_X509(out.get(), sk_X509_value(chain, i)) == 1;
    ok = ok && PEM_write_bio_PrivateKey(out.get(), SSL_CTX_get0_privatekey(from), nullptr, nullptr, 0, nullptr, nullptr) == 1;
    if (!ok) {
        ERR_clear_error();
        return "the certificate served could not be written as PEM";
    }
    char* data = nullptr;
    const long size = BIO_get_mem_data(out.get(), &data);
    const std::string_view text(data, static_cast<std::size_t>(size));
    std::string problem;
    if (kept_text(cfg, path) != text) problem = write_file_atomic(path.string(), text, 0600);
    OPENSSL_cleanse(data, static_cast<std::size_t>(size));
    return problem;
}

std::shared_ptr<asio::ssl::context> kept_certificate(const Config& cfg, const TlsConfig& t) {
    std::string text = kept_text(cfg, kept_certificate_path(cfg, t));
    if (text.empty()) return nullptr;
    auto ctx = std::make_shared<asio::ssl::context>(asio::ssl::context::tls_server);
    SSL_CTX* const to = ctx->native_handle();
    const BioPtr key(BIO_new_mem_buf(text.data(), static_cast<int>(text.size())));
    const KeyPtr own(PEM_read_bio_PrivateKey(key.get(), nullptr, [](char*, int, int, void*) { return -1; }, nullptr));
    const bool ok = own && use_chain(to, text) && SSL_CTX_use_PrivateKey(to, own.get()) == 1 && SSL_CTX_check_private_key(to) == 1;
    ERR_clear_error();
    OPENSSL_cleanse(text.data(), text.size());
    return ok ? ctx : nullptr;
}

void remove_kept_certificates(const Config& cfg, const std::vector<std::filesystem::path>& but) {
    std::error_code ec;
    std::vector<std::filesystem::path> gone;
    for (std::filesystem::directory_iterator it(served_record(cfg).parent_path(), ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();  // or a writer's unfinished ".certificate-..."
        if (std::string_view(name).substr(name.starts_with('.')).starts_with(kKeptPrefix) && std::find(but.begin(), but.end(), it->path()) == but.end()) gone.push_back(it->path());
    }
    for (const auto& p : gone) std::filesystem::remove(p, ec);
}
#endif

std::vector<AccessNotice> check_certificates(Config& cfg, const Config* running) {
    std::vector<AccessNotice> notes;
#ifdef AGENSIO_HAS_TLS
    // The start reads the files as root when server.user names another account; a -t that is not
    // root cannot tell a key it may not read from one the start may not read.
    bool judge_unreadable = true;
#ifndef _WIN32
    if (::geteuid() != 0 && !cfg.user.empty()) {
        unsigned uid = 0, gid = 0;
        judge_unreadable = system_facts().user(cfg.user, uid, gid) && uid == ::geteuid();
    }
#endif
    // The running generation holds a pair for every pair its sites name, so those are what a carried
    // site keeps (the material itself is not needed to tell).
    CertificateSet loaded, previous;
    if (running)
        for (const auto& s : running->sites)
            if (s.tls) previous.emplace(s.tls->cert.string() + '\n' + s.tls->key.string(), nullptr);
    std::vector<std::string> kept;
    isolate_certificates(cfg, running, loaded, running ? &previous : nullptr,
                         [&](const TlsConfig& t, std::string& error) -> std::shared_ptr<asio::ssl::context> {
                             std::error_code ec;
                             if (t.automatic && (!std::filesystem::is_regular_file(t.cert, ec) || !std::filesystem::is_regular_file(t.key, ec)))
                                 return std::make_shared<asio::ssl::context>(asio::ssl::context::tls_server);  // the start or reload writes a placeholder
#ifndef _WIN32
                             if (!judge_unreadable)
                                 for (const auto& f : {t.cert, t.key}) {
                                     const int fd = ::open(f.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
                                     if (fd >= 0) ::close(fd);
                                     else if (errno == EACCES) {
                                         notes.push_back({"certificate_not_checked", "info", {},
                                                          f.string() + ": not checked, this account cannot read it; agensio -t as root loads the pair as the start does", {}});
                                         return std::make_shared<asio::ssl::context>(asio::ssl::context::tls_server);
                                     }
                                 }
#endif
                             return load_certificate_pair(t, error);
                         },
                         kept);
    for (auto& n : certificate_notices(cfg, loaded, true)) notes.push_back(std::move(n));
#else
    (void)cfg;
    (void)running;
#endif
    return notes;
}

std::string certificate_problem(const Config& cfg, const TlsConfig& t, std::string& fix) {
    fix.clear();
    std::string error;
#ifdef AGENSIO_HAS_TLS
    if (load_certificate_pair(t, error)) return "";
    error += server_lacks(cfg, t);
    const HostFacts facts = system_facts();
    for (const auto& file : {t.cert.string(), t.key.string()}) {
        std::string one;
        if (!server_read_problem(cfg, facts, file, one).empty() && !one.empty()) fix += (fix.empty() ? "" : " && ") + one;
    }
#else
    (void)cfg;
    (void)t;
#endif
    return error;
}

}  // namespace agensio
