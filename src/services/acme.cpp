// ACME v2 client (RFC 8555), HTTP-01. See acme.hpp.
#include "services/acme.hpp"

#ifdef AGENSIO_HAS_TLS

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <locale>
#include <sstream>
#include <system_error>

#include <asio/ssl.hpp>
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "core/host.hpp"
#include "core/openssl_compat.hpp"
#include "file.hpp"
#include "services/json.hpp"
#include "services/root_paths.hpp"
#include "services/timed_io.hpp"

namespace agensio {

namespace fs = std::filesystem;
using Clock = std::chrono::system_clock;

namespace acme {

namespace {

constexpr const char* kPlaceholderName = "agensio placeholder";

std::string ssl_error() {
    char buf[256];
    const unsigned long e = ERR_get_error();
    if (!e) return "unknown OpenSSL error";
    ERR_error_string_n(e, buf, sizeof buf);
    ERR_clear_error();
    return buf;
}

struct PkeyDeleter { void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); } };
struct BioDeleter { void operator()(BIO* b) const noexcept { BIO_free(b); } };
struct X509Deleter { void operator()(X509* x) const noexcept { X509_free(x); } };
struct ReqDeleter { void operator()(X509_REQ* r) const noexcept { X509_REQ_free(r); } };
struct MdCtxDeleter { void operator()(EVP_MD_CTX* c) const noexcept { EVP_MD_CTX_free(c); } };
struct BnDeleter { void operator()(BIGNUM* b) const noexcept { BN_free(b); } };
struct NameDeleter { void operator()(X509_NAME* n) const noexcept { X509_NAME_free(n); } };
using Pkey = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using Bio = std::unique_ptr<BIO, BioDeleter>;
using Cert = std::unique_ptr<X509, X509Deleter>;

Pkey generate_key() { return Pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")); }

std::string key_to_pem(EVP_PKEY* key) {
    Bio bio(BIO_new(BIO_s_mem()));
    if (!bio || !PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr)) return {};
    char* data = nullptr;
    const long n = BIO_get_mem_data(bio.get(), &data);
    return std::string(data, static_cast<std::size_t>(n));
}

Pkey key_from_pem(const std::string& pem) {
    Bio bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) return nullptr;
    // A key with a password is refused, never asked for at the terminal a server was started from.
    return Pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, [](char*, int, int, void*) { return -1; }, nullptr));
}

bool read_file(const fs::path& p, std::string& out) {
    return read_regular_file(p.string(), 1024 * 1024, out);
}

// Writes `data` to a sibling temp file with `mode` and renames it over `p`.
bool write_file(const fs::path& p, const std::string& data, mode_t mode, std::string& error) {
    const fs::path tmp = p.string() + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) {
        error = "cannot write " + tmp.string() + ": " + std::strerror(errno);
        return false;
    }
    std::size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = ::write(fd, data.data() + done, data.size() - done);
        if (n < 0) {
            error = "cannot write " + tmp.string() + ": " + std::strerror(errno);
            ::close(fd);
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    ::fchmod(fd, mode);
    ::close(fd);
    std::error_code ec;
    fs::rename(tmp, p, ec);
    if (ec) {
        error = "cannot rename " + tmp.string() + ": " + ec.message();
        return false;
    }
    return true;
}

std::string sha256(std::string_view data) {
    unsigned char out[32];
    unsigned n = 0;
    EVP_Digest(data.data(), data.size(), out, &n, EVP_sha256(), nullptr);
    return std::string(reinterpret_cast<const char*>(out), n);
}

// EC public coordinates as 32-byte big-endian strings.
bool ec_point(EVP_PKEY* key, std::string& x, std::string& y) {
    BIGNUM* bx = nullptr;
    BIGNUM* by = nullptr;
    if (!EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &bx) ||
        !EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &by)) {
        BN_free(bx);
        BN_free(by);
        return false;
    }
    unsigned char buf[32];
    BN_bn2binpad(bx, buf, 32);
    x.assign(reinterpret_cast<const char*>(buf), 32);
    BN_bn2binpad(by, buf, 32);
    y.assign(reinterpret_cast<const char*>(buf), 32);
    BN_free(bx);
    BN_free(by);
    return true;
}

std::string jwk_json(EVP_PKEY* key) {
    std::string x, y;
    if (!ec_point(key, x, y)) return {};
    // Lexicographic member order: what the RFC 7638 thumbprint hashes.
    return "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + base64url(x) + "\",\"y\":\"" + base64url(y) + "\"}";
}

// ES256: raw r||s (64 bytes) of the ECDSA signature over SHA-256.
bool es256_sign(EVP_PKEY* key, std::string_view data, std::string& out) {
    std::unique_ptr<EVP_MD_CTX, MdCtxDeleter> ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1) return false;
    std::size_t len = 0;
    if (EVP_DigestSign(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char*>(data.data()), data.size()) != 1)
        return false;
    std::string der(len, '\0');
    if (EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(der.data()), &len,
                       reinterpret_cast<const unsigned char*>(data.data()), data.size()) != 1)
        return false;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(len));
    if (!sig) return false;
    unsigned char raw[64];
    BN_bn2binpad(ECDSA_SIG_get0_r(sig), raw, 32);
    BN_bn2binpad(ECDSA_SIG_get0_s(sig), raw + 32, 32);
    ECDSA_SIG_free(sig);
    out.assign(reinterpret_cast<const char*>(raw), 64);
    return true;
}

bool es256_verify(EVP_PKEY* key, std::string_view data, std::string_view raw) {
    if (raw.size() != 64) return false;
    ECDSA_SIG* sig = ECDSA_SIG_new();
    BIGNUM* r = BN_bin2bn(reinterpret_cast<const unsigned char*>(raw.data()), 32, nullptr);
    BIGNUM* s = BN_bin2bn(reinterpret_cast<const unsigned char*>(raw.data()) + 32, 32, nullptr);
    ECDSA_SIG_set0(sig, r, s);
    unsigned char* der = nullptr;
    const int len = i2d_ECDSA_SIG(sig, &der);
    ECDSA_SIG_free(sig);
    if (len <= 0) return false;
    std::unique_ptr<EVP_MD_CTX, MdCtxDeleter> ctx(EVP_MD_CTX_new());
    bool ok = ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) == 1 &&
              EVP_DigestVerify(ctx.get(), der, static_cast<std::size_t>(len),
                               reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
    OPENSSL_free(der);
    return ok;
}

std::string base64url_decode(std::string_view in) {
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };
    std::string out;
    unsigned acc = 0;
    int bits = 0;
    for (char c : in) {
        const int v = value(c);
        if (v < 0) break;
        acc = (acc << 6) | static_cast<unsigned>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

// A subject of one entry, CN = `cn`, to be set on a request or a certificate, which copies it. Built on its own
// because OpenSSL 4 hands out the name inside an X509 or an X509_REQ as const (3.x let it be edited in place).
// A name the entry does not take is left out, as before: the names that count are in subjectAltName.
std::unique_ptr<X509_NAME, NameDeleter> common_name(const char* cn) {
    std::unique_ptr<X509_NAME, NameDeleter> name(X509_NAME_new());
    if (name) X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    return name;
}

// DER CSR for `names` signed by `key`, base64url encoded.
std::string make_csr(EVP_PKEY* key, const std::vector<std::string>& names, std::string& error) {
    std::unique_ptr<X509_REQ, ReqDeleter> req(X509_REQ_new());
    if (!req || !X509_REQ_set_version(req.get(), 0) || !X509_REQ_set_pubkey(req.get(), key)) {
        error = "CSR: " + ssl_error();
        return {};
    }
    if (const auto subject = common_name(names.front().c_str())) X509_REQ_set_subject_name(req.get(), subject.get());
    std::string san;
    for (const auto& n : names) san += (san.empty() ? "DNS:" : ",DNS:") + n;
    STACK_OF(X509_EXTENSION)* exts = sk_X509_EXTENSION_new_null();
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, san.c_str());
    if (!ext) {
        sk_X509_EXTENSION_free(exts);
        error = "CSR subjectAltName: " + ssl_error();
        return {};
    }
    sk_X509_EXTENSION_push(exts, ext);
    X509_REQ_add_extensions(req.get(), exts);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    if (X509_REQ_sign(req.get(), key, EVP_sha256()) <= 0) {
        error = "CSR sign: " + ssl_error();
        return {};
    }
    unsigned char* der = nullptr;
    const int len = i2d_X509_REQ(req.get(), &der);
    if (len <= 0) {
        error = "CSR encode: " + ssl_error();
        return {};
    }
    std::string out = base64url(std::string_view(reinterpret_cast<const char*>(der), static_cast<std::size_t>(len)));
    OPENSSL_free(der);
    return out;
}

// A self-signed certificate for `names`, valid a week, marked as ours so it is always renewed.
std::string placeholder_pem(EVP_PKEY* key, const std::vector<std::string>& names) {
    Cert x(X509_new());
    X509_set_version(x.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 7 * 24 * 3600);
    X509_set_pubkey(x.get(), key);
    if (const auto name = common_name(kPlaceholderName)) {
        X509_set_subject_name(x.get(), name.get());
        X509_set_issuer_name(x.get(), name.get());
    }
    std::string san;
    for (const auto& n : names) san += (san.empty() ? "DNS:" : ",DNS:") + n;
    if (X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, san.c_str())) {
        X509_add_ext(x.get(), ext, -1);
        X509_EXTENSION_free(ext);
    }
    if (X509_sign(x.get(), key, EVP_sha256()) <= 0) return {};
    Bio bio(BIO_new(BIO_s_mem()));
    if (!PEM_write_bio_X509(bio.get(), x.get())) return {};
    char* data = nullptr;
    const long n = BIO_get_mem_data(bio.get(), &data);
    return std::string(data, static_cast<std::size_t>(n));
}

bool asn1_time(const ASN1_TIME* t, Clock::time_point& out) {
    std::tm tm{};
    if (!ASN1_TIME_to_tm(t, &tm)) return false;
    out = Clock::from_time_t(timegm(&tm));
    return true;
}

// ---- the HTTPS client: one request per connection, blocking, on the manager's thread ----

struct HttpReply {
    int status = 0;
    std::string body;
    std::string nonce;     // Replay-Nonce
    std::string location;  // Location
    std::string retry_after;  // Retry-After, as sent
};

bool split_url(const std::string& url, std::string& host, std::string& port, std::string& path) {
    if (!url.starts_with("https://")) return false;
    std::string rest = url.substr(8);
    const std::size_t slash = rest.find('/');
    std::string authority = rest.substr(0, slash);
    path = slash == std::string::npos ? "/" : rest.substr(slash);
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string::npos && authority.find(']') == std::string::npos) {
        host = authority.substr(0, colon);
        port = authority.substr(colon + 1);
    } else {
        host = authority;
        port = "443";
    }
    return !host.empty();
}

std::string dechunk(std::string_view in) {
    std::string out;
    std::size_t pos = 0;
    for (;;) {
        const std::size_t eol = in.find("\r\n", pos);
        if (eol == std::string_view::npos) return out;
        const std::size_t size = std::strtoul(std::string(in.substr(pos, eol - pos)).c_str(), nullptr, 16);
        if (size == 0) return out;
        pos = eol + 2;
        if (pos + size > in.size()) return out;
        out.append(in.data() + pos, size);
        pos += size + 2;
    }
}

bool https_request(const AcmeConfig& cfg, const std::atomic<bool>& stop, const std::string& method, const std::string& url,
                   const std::string& body, HttpReply& reply, std::string& error) {
    std::string host, port, path;
    if (!split_url(url, host, port, path)) {
        error = "ACME directory URLs must be https://: " + url;
        return false;
    }
    try {
        asio::io_context io;
        asio::ssl::context tls(asio::ssl::context::tls_client);
        tls.set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                        asio::ssl::context::no_sslv3 | asio::ssl::context::no_tlsv1 | asio::ssl::context::no_tlsv1_1);
        if (!cfg.ca_file.empty()) tls.load_verify_file(cfg.ca_file);
        else tls.set_default_verify_paths();
        tls.set_verify_mode(asio::ssl::verify_peer);
        asio::ip::tcp::resolver resolver(io);
        auto endpoints = resolver.resolve(host, port);
        asio::ssl::stream<asio::ip::tcp::socket> stream(io, tls);
        // Every step within cfg.timeout_s, whatever the CA does (services/timed_io.hpp: a socket timeout
        // bounds nothing under Asio's synchronous calls, and this thread renews every certificate).
        const auto limit = std::chrono::seconds(cfg.timeout_s);
        const auto close = [&stream] {
            asio::error_code ignored;
            stream.lowest_layer().close(ignored);
        };
        const auto failed = [&](const char* step, const asio::error_code& ec) {
            error = method + " " + url + ": " + step + ": " +
                    (ec == asio::error::timed_out ? "timed out after " + std::to_string(cfg.timeout_s) + " s without an answer" : ec.message());
            return false;
        };
        asio::error_code ec = timed_io::run(
            io, limit,
            [&](auto done) {
                asio::async_connect(stream.lowest_layer(), endpoints,
                                    [done](const asio::error_code& e, const asio::ip::tcp::endpoint&) { done(e); });
            },
            close, &stop);
        if (ec) return failed("connecting", ec);
        stream.lowest_layer().set_option(asio::ip::tcp::no_delay(true));
        (void)tls::send_server_name(stream.native_handle(), host.c_str());
        (void)tls::expect_peer_name(stream.native_handle(), host.c_str());
        ec = timed_io::run(
            io, limit,
            [&](auto done) { stream.async_handshake(asio::ssl::stream_base::client, [done](const asio::error_code& e) { done(e); }); }, close, &stop);
        if (ec) return failed("TLS handshake", ec);

        std::string req = method + " " + path + " HTTP/1.1\r\nHost: " + host + (port == "443" ? "" : ":" + port) +
                          "\r\nUser-Agent: agensio/" AGENSIO_VERSION "\r\nConnection: close\r\nAccept: */*\r\n";
        if (!body.empty())
            req += "Content-Type: application/jose+json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
        req += "\r\n" + body;
        ec = timed_io::run(
            io, limit,
            [&](auto done) { asio::async_write(stream, asio::buffer(req), [done](const asio::error_code& e, std::size_t) { done(e); }); },
            close, &stop);
        if (ec) return failed("sending the request", ec);

        std::string raw;
        char buf[8192];
        for (;;) {
            std::size_t n = 0;
            ec = timed_io::run(
                io, limit,
                [&](auto done) {
                    stream.async_read_some(asio::buffer(buf), [done, &n](const asio::error_code& r, std::size_t k) {
                        n = k;
                        done(r);
                    });
                },
                close, &stop);
            if (n) raw.append(buf, n);
            if (ec == asio::error::timed_out || ec == asio::error::operation_aborted) return failed("reading the answer", ec);
            if (ec) break;
            if (raw.size() > (1u << 20)) break;
        }
        // eof, ssl short read and a peer that closes without close_notify are all the end.
        const std::size_t head_end = raw.find("\r\n\r\n");
        if (head_end == std::string::npos) {
            error = "no HTTP response from " + host + " (" + ec.message() + ")";
            return false;
        }
        std::string_view head(raw.data(), head_end);
        reply.status = std::atoi(std::string(head.substr(head.find(' ') + 1, 3)).c_str());
        bool chunked = false;
        std::size_t line = head.find("\r\n");
        while (line != std::string_view::npos) {
            std::string_view l = head.substr(line + 2);
            const std::size_t next = l.find("\r\n");
            if (next != std::string_view::npos) l = l.substr(0, next);
            const std::size_t colon = l.find(':');
            if (colon != std::string_view::npos) {
                std::string name(l.substr(0, colon));
                std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
                std::string_view value = l.substr(colon + 1);
                while (!value.empty() && value.front() == ' ') value.remove_prefix(1);
                if (name == "replay-nonce") reply.nonce = value;
                else if (name == "location") reply.location = value;
                else if (name == "retry-after") reply.retry_after = value;
                else if (name == "transfer-encoding" && value.find("chunked") != std::string_view::npos) chunked = true;
            }
            line = next == std::string_view::npos ? next : line + 2 + next;
        }
        std::string_view rest(raw.data() + head_end + 4, raw.size() - head_end - 4);
        reply.body = chunked ? dechunk(rest) : std::string(rest);
        return true;
    } catch (const std::exception& e) {
        error = std::string(method) + " " + url + ": " + e.what();
        return false;
    }
}

// The account and the signed requests of one session.
class Session {
public:
    Session(const AcmeConfig& cfg, ErrorLog& log, std::chrono::seconds& asked, const std::atomic<bool>& stop)
        : cfg_(cfg), log_(log), asked_(asked), stop_(stop) {}

    bool open(const fs::path& account_key, std::string& error) {
        std::string pem;
        if (!read_file(account_key, pem)) {
            Pkey key = generate_key();
            pem = key ? key_to_pem(key.get()) : std::string();
            if (pem.empty() || !write_file(account_key, pem, 0600, error)) {
                if (error.empty()) error = "cannot create the account key: " + ssl_error();
                return false;
            }
            log_.info("acme: created account key " + account_key.string());
        }
        key_ = key_from_pem(pem);
        if (!key_) {
            error = "cannot read " + account_key.string() + ": " + ssl_error();
            return false;
        }
        jwk_ = jwk_json(key_.get());
        thumbprint_ = base64url(sha256(jwk_));
        HttpReply dir;
        if (!request("GET", cfg_.directory, "", dir, error)) return false;
        json::Value d;
        if (dir.status != 200 || !json::parse(dir.body, d, error)) {
            error = "directory " + cfg_.directory + ": HTTP " + std::to_string(dir.status) + " " + error;
            return false;
        }
        new_nonce_ = d.get("newNonce");
        new_account_ = d.get("newAccount");
        new_order_ = d.get("newOrder");
        if (new_nonce_.empty() || new_account_.empty() || new_order_.empty()) {
            error = "directory " + cfg_.directory + " lacks newNonce/newAccount/newOrder";
            return false;
        }
        // The account: created or found by key (RFC 8555 section 7.3).
        json::Value acct = json::Value::object();
        acct.set("termsOfServiceAgreed", true);
        if (!cfg_.email.empty()) acct.set("contact", json::Value::array().push("mailto:" + cfg_.email));
        HttpReply r;
        if (!post(new_account_, acct.dump(), r, error)) return false;
        if (r.status != 200 && r.status != 201) {
            error = "newAccount: " + problem(r);
            return false;
        }
        kid_ = r.location;
        if (kid_.empty()) {
            error = "newAccount: no account URL in the reply";
            return false;
        }
        return true;
    }

    const std::string& thumbprint() const noexcept { return thumbprint_; }
    const std::string& new_order() const noexcept { return new_order_; }

    // A signed POST (payload "" is POST-as-GET). A refused nonce is not a refused request: it is sent again with the
    // nonce the refusal carried, which is the one to use (RFC 8555 6.5). At most five times, one after the other: the
    // server takes each nonce once, and one of ours is refused when another of its machines gets it or it restarted.
    // One retry (until alpha.167) lost an order an hour for two such answers in a row. Five are far below what Let's
    // Encrypt takes from an address (its rate limits of 2026-08: 250 requests a second), and no failed validation.
    bool post(const std::string& url, const std::string& payload, HttpReply& reply, std::string& error) {
        for (int attempt = 0; attempt < 5; ++attempt) {
            if (nonce_.empty() && !fetch_nonce(error)) return false;
            json::Value header = json::Value::object();
            header.set("alg", "ES256").set("nonce", nonce_).set("url", url);
            std::string header_text;
            if (kid_.empty()) {
                header_text = "{\"alg\":\"ES256\",\"jwk\":" + jwk_ + ",\"nonce\":" + json::Value(nonce_).dump() +
                              ",\"url\":" + json::Value(url).dump() + "}";
            } else {
                header.set("kid", kid_);
                header_text = header.dump();
            }
            nonce_.clear();
            const std::string body = jws_sign(key_pem_cache(), header_text, payload, error);
            if (body.empty()) return false;
            reply = HttpReply{};
            if (!request("POST", url, body, reply, error)) return false;
            nonce_ = reply.nonce;
            if (reply.status == 400 && reply.body.find("badNonce") != std::string::npos) continue;
            return true;
        }
        error = url + " refused five nonces in a row (badNonce)";
        return false;
    }

    // Waits `time` out; false as soon as the server stops.
    bool pause(std::chrono::seconds time) const {
        using std::chrono::steady_clock;
        for (const auto until = steady_clock::now() + time; !stop_ && steady_clock::now() < until;)
            std::this_thread::sleep_for(std::min<steady_clock::duration>(until - steady_clock::now(), timed_io::kStopCheck));
        return !stop_;
    }

    void next_after(std::chrono::seconds time) { asked_ = time; }

    static std::string problem(const HttpReply& r) {
        json::Value p;
        std::string ignored;
        if (json::parse(r.body, p, ignored) && p.is_object())
            return "HTTP " + std::to_string(r.status) + " " + std::string(p.get("type")) + ": " +
                   std::string(p.get("detail"));
        return "HTTP " + std::to_string(r.status) + " " + r.body.substr(0, 200);
    }

private:
    // The wait an error answer asks for is the order's when it is the last one.
    bool request(const char* method, const std::string& url, const std::string& body, HttpReply& reply, std::string& error) {
        asked_ = {};
        if (!https_request(cfg_, stop_, method, url, body, reply, error)) return false;
        if (reply.status >= 400) asked_ = retry_after(reply.retry_after, Clock::now());
        return true;
    }
    bool fetch_nonce(std::string& error) {
        HttpReply r;
        if (!request("HEAD", new_nonce_, "", r, error)) return false;
        nonce_ = r.nonce;
        if (nonce_.empty()) {
            error = "newNonce gave no Replay-Nonce";
            return false;
        }
        return true;
    }
    const std::string& key_pem_cache() {
        if (pem_.empty()) pem_ = key_to_pem(key_.get());
        return pem_;
    }

    const AcmeConfig& cfg_;
    ErrorLog& log_;
    std::chrono::seconds& asked_;
    const std::atomic<bool>& stop_;
    Pkey key_;
    std::string pem_, jwk_, thumbprint_, kid_, nonce_;
    std::string new_nonce_, new_account_, new_order_;
};

// The hour of the schedule (AGENSIO_ACME_RETRY_SECONDS for the tests).
std::chrono::seconds retry_unit() {
    static const std::chrono::seconds unit = [] {
        const char* s = std::getenv("AGENSIO_ACME_RETRY_SECONDS");
        return std::chrono::seconds(s && std::atoi(s) > 0 ? std::atoi(s) : 3600);
    }();
    return unit;
}

// Asks about `url` (POST-as-GET) until the CA has decided: once a second, or as often as it asks for (Retry-After). Of an
// order that is the CA's to say (RFC 8555 7.4: ask "after the time given"), from its answer to finalize on (`first`), for
// five minutes at most (a twelfth of the schedule's hour): the certificate is being made, and one given up is lost, since
// the next try is a new order. A time they do not reach is what that one waits for. A validation has a minute, and the CA
// only suggests an interval (7.5.1), one CA's a day: ten seconds at most, so a name it validates meanwhile is not lost.
enum class Polled { validation, order };
bool poll(Session& s, const std::string& url, Polled what, std::string_view first, json::Value& out, std::string& error) {
    using std::chrono::seconds;
    const bool order = what == Polled::order;
    seconds left = order ? retry_unit() / 12 : seconds(60), asked = retry_after(first, Clock::now());
    do {
        const seconds pause = std::min({asked, left, order ? left : seconds(10)});
        if (!s.pause(pause)) break;
        left -= pause;
        HttpReply r;
        if (!s.post(url, "", r, error)) return false;
        if (r.status != 200) {
            error = Session::problem(r);
            return false;
        }
        if (!json::parse(r.body, out, error)) return false;
        const std::string_view status = out.get("status");
        if (status != "processing" && status != (order ? "ready" : "pending")) return true;
        asked = std::max(retry_after(r.retry_after, Clock::now()), seconds(1));
    } while (left > seconds(0));
    if (order) s.next_after(asked);
    error = "timed out waiting for " + url;
    return false;
}

}  // namespace

// ---- public helpers ----

std::string base64url(std::string_view bytes) {
    static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    std::size_t i = 0;
    while (i + 3 <= bytes.size()) {
        const unsigned v = (static_cast<unsigned char>(bytes[i]) << 16) | (static_cast<unsigned char>(bytes[i + 1]) << 8) |
                           static_cast<unsigned char>(bytes[i + 2]);
        out.push_back(alphabet[(v >> 18) & 63]);
        out.push_back(alphabet[(v >> 12) & 63]);
        out.push_back(alphabet[(v >> 6) & 63]);
        out.push_back(alphabet[v & 63]);
        i += 3;
    }
    if (bytes.size() - i == 1) {
        const unsigned v = static_cast<unsigned char>(bytes[i]) << 16;
        out.push_back(alphabet[(v >> 18) & 63]);
        out.push_back(alphabet[(v >> 12) & 63]);
    } else if (bytes.size() - i == 2) {
        const unsigned v = (static_cast<unsigned char>(bytes[i]) << 16) | (static_cast<unsigned char>(bytes[i + 1]) << 8);
        out.push_back(alphabet[(v >> 18) & 63]);
        out.push_back(alphabet[(v >> 12) & 63]);
        out.push_back(alphabet[(v >> 6) & 63]);
    }
    return out;
}

std::string jws_sign(const std::string& pem_key, std::string_view protected_header, std::string_view payload,
                     std::string& error) {
    Pkey key = key_from_pem(pem_key);
    if (!key) {
        error = "JWS: bad key: " + ssl_error();
        return {};
    }
    const std::string p = base64url(protected_header);
    const std::string b = base64url(payload);
    std::string sig;
    if (!es256_sign(key.get(), p + "." + b, sig)) {
        error = "JWS: sign: " + ssl_error();
        return {};
    }
    return "{\"protected\":\"" + p + "\",\"payload\":\"" + b + "\",\"signature\":\"" + base64url(sig) + "\"}";
}

bool jws_verify(const std::string& pem_key, std::string_view jws_json, std::string& error) {
    Pkey key = key_from_pem(pem_key);
    json::Value v;
    if (!key || !json::parse(jws_json, v, error)) return false;
    const std::string signing_input = std::string(v.get("protected")) + "." + std::string(v.get("payload"));
    if (!es256_verify(key.get(), signing_input, base64url_decode(v.get("signature")))) {
        error = "signature does not verify";
        return false;
    }
    return true;
}

bool jwk_of(const std::string& pem_key, std::string& jwk, std::string& thumbprint, std::string& error) {
    Pkey key = key_from_pem(pem_key);
    if (!key) {
        error = ssl_error();
        return false;
    }
    jwk = jwk_json(key.get());
    thumbprint = base64url(sha256(jwk));
    return !jwk.empty();
}

std::vector<AcmeSite> sites_of(const Config& cfg) {
    std::vector<AcmeSite> out;
    for (const auto& site : cfg.sites) {
        if (!site.tls || !site.tls->automatic) continue;
        if (std::any_of(out.begin(), out.end(), [&](const AcmeSite& s) { return s.cert == site.tls->cert; })) continue;
        AcmeSite s;
        s.names = site.server_names;
        s.cert = site.tls->cert;
        s.key = site.tls->key;
        s.dir = s.cert.parent_path();
        out.push_back(std::move(s));
    }
    return out;
}

void prepare_storage(const Config& cfg, const std::vector<AcmeSite>& sites, int uid, int gid) {
    if (sites.empty()) return;
    std::string why;
    const auto folder = [&](const fs::path& path) {
        rootpath::Fd dir = rootpath::prepare_dir(path, {uid, gid}, 0700, why);
        if (!why.empty()) throw std::runtime_error("acme: " + why);
        return dir;
    };
    // A file of the folder given to the account; false when there is none.
    const auto own = [&](const rootpath::Fd& dir, const fs::path& path) {
        const rootpath::Fd file = rootpath::open_file(dir, path.filename().string(), O_RDONLY, why);
        if (file && uid >= 0 && ::fchown(file.get(), static_cast<uid_t>(uid), static_cast<gid_t>(gid)) != 0) why = std::strerror(errno);
        if (!why.empty()) throw std::runtime_error("acme: " + path.string() + ": " + why);
        return static_cast<bool>(file);
    };
    const fs::path storage = cfg.acme.storage;
    const rootpath::Fd top = folder(storage);
    for (const auto& site : sites) {
        const rootpath::Fd dir = folder(site.dir);
        const bool have_key = own(dir, site.key), have_cert = own(dir, site.cert);
        if (have_key && have_cert) continue;
        Pkey key = generate_key();
        const std::string pem = key ? key_to_pem(key.get()) : std::string();
        const std::string cert = key ? placeholder_pem(key.get(), site.names) : std::string();
        if (pem.empty() || cert.empty()) why = ssl_error();
        if (why.empty()) why = write_file_atomic(site.key.filename().string(), pem, 0600, dir.get());
        if (why.empty()) why = write_file_atomic(site.cert.filename().string(), cert, 0644, dir.get());
        if (!why.empty()) throw std::runtime_error("acme: placeholder certificate for " + site.names.front() + " in " + site.dir.string() + ": " + why);
        own(dir, site.key);
        own(dir, site.cert);
    }
    own(top, storage / "account.key");
}

bool renewal_due(Clock::time_point not_before, Clock::time_point not_after, Clock::time_point now) noexcept {
    if (now >= not_after) return true;
    const auto lifetime = not_after - not_before;
    return (not_after - now) * 3 < lifetime;
}

bool certificate_info(const fs::path& cert_path, CertInfo& out, std::string& error) {
    std::string pem;
    if (!read_file(cert_path, pem)) {
        error = "no certificate file";
        return false;
    }
    Bio bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    Cert x(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    if (!x) {
        error = "not a PEM certificate";
        return false;
    }
    return certificate_info_of(x.get(), out, error);
}

std::vector<std::string> certificate_names(const X509* x) {
    std::vector<std::string> names;
    if (!x) return names;
    bool dns = false;  // a DNS name in the subjectAltName: the CN is then no name of the certificate
    if (auto* sans = static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(x, NID_subject_alt_name, nullptr, nullptr))) {
        for (int i = 0; i < sk_GENERAL_NAME_num(sans); ++i) {
            const GENERAL_NAME* g = sk_GENERAL_NAME_value(sans, i);
            if (g->type == GEN_DNS) {
                dns = true;
                names.emplace_back(tls::asn1_text(g->d.dNSName));
            } else if (g->type == GEN_IPADD) {
                const unsigned char* b = ASN1_STRING_get0_data(g->d.iPAddress);
                const std::size_t len = tls::asn1_length(g->d.iPAddress);
                if (len == 4) {
                    names.push_back(asio::ip::address_v4(std::array<unsigned char, 4>{b[0], b[1], b[2], b[3]}).to_string());
                } else if (len == 16) {
                    std::array<unsigned char, 16> v6{};
                    std::copy(b, b + 16, v6.begin());
                    names.push_back(asio::ip::address_v6(v6).to_string());
                }
            }
        }
        GENERAL_NAMES_free(sans);
    }
    if (dns) return names;
    // Every CN, each as text, as X509_check_host tries them (do_x509_check: each commonName entry in
    // turn, through ASN1_STRING_to_UTF8). Until 0.1.0-alpha.147 only the first was read, and as its
    // raw bytes, so a second CN and one written as a BMPString named nothing (the test VPS's report
    // on alpha.146, F1). The text whole: a NUL byte inside makes it no host name, never a shorter one.
    const X509_NAME* subject = X509_get_subject_name(x);
    for (int at = -1; subject && (at = X509_NAME_get_index_by_NID(subject, NID_commonName, at)) >= 0;) {
        const X509_NAME_ENTRY* entry = X509_NAME_get_entry(subject, at);
        const std::string cn = tls::asn1_utf8(entry ? X509_NAME_ENTRY_get_data(entry) : nullptr);
        const std::string_view name = cn;
        if (!valid_host_name(name.starts_with("*.") ? name.substr(2) : name)) continue;
        if (std::find(names.begin(), names.end(), cn) == names.end()) names.push_back(cn);
    }
    return names;
}

bool certificate_info_of(const X509* x509, CertInfo& out, std::string& error) {
    if (!x509) {
        error = "no certificate";
        return false;
    }
    struct View {
        const X509* p;
        const X509* get() const noexcept { return p; }
    } x{x509};
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    out.fingerprint.clear();
    if (X509_digest(x.get(), EVP_sha256(), md, &md_len) == 1) {
        static const char* hex = "0123456789abcdef";
        for (unsigned int i = 0; i < md_len; ++i) {
            out.fingerprint.push_back(hex[md[i] >> 4]);
            out.fingerprint.push_back(hex[md[i] & 15]);
        }
    }
    const std::string cn = tls::common_name_text(X509_get_issuer_name(x.get()), 127);
    out.issuer = cn;
    out.placeholder = cn == kPlaceholderName;
    out.names = certificate_names(x.get());
    if (!asn1_time(X509_get0_notBefore(x.get()), out.not_before) || !asn1_time(X509_get0_notAfter(x.get()), out.not_after)) {
        error = "unreadable validity";
        return false;
    }
    return true;
}

bool needs_renewal(const fs::path& cert_path, const std::vector<std::string>& names, Clock::time_point now,
                   std::string& why) {
    CertInfo info;
    std::string error;
    if (!certificate_info(cert_path, info, error)) {
        why = error == "no certificate file" ? "no certificate yet" : "unreadable certificate";
        return true;
    }
    if (info.placeholder) {
        why = "placeholder certificate";
        return true;
    }
    for (const auto& n : names)
        if (std::find(info.names.begin(), info.names.end(), n) == info.names.end()) {
            why = "certificate does not cover " + n;
            return true;
        }
    if (renewal_due(info.not_before, info.not_after, now)) {
        why = "less than a third of the lifetime left";
        return true;
    }
    return false;
}

std::chrono::seconds retry_after(std::string_view value, Clock::time_point now) {
    using std::chrono::seconds;
    constexpr seconds most = std::chrono::hours(7 * 24);
    if (value.empty()) return seconds(0);
    if (value.find_first_not_of("0123456789") == std::string_view::npos) {
        long long n = 0;
        const auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
        return ec == std::errc() && n < most.count() ? seconds(n) : most;
    }
    std::tm tm{};
    std::istringstream in{std::string(value)};
    in.imbue(std::locale::classic());
    in >> std::get_time(&tm, "%a, %d %b %Y %H:%M:%S GMT");
    if (in.fail() || in.peek() != std::istringstream::traits_type::eof()) return seconds(0);
    return std::clamp(std::chrono::duration_cast<seconds>(Clock::from_time_t(timegm(&tm)) - now), seconds(0), most);
}

std::chrono::seconds retry_delay(int failures, std::chrono::seconds asked) noexcept {
    const int hours = failures > 5 ? 24 : 1 << std::max(failures - 1, 0);
    return std::max(retry_unit() * hours, asked);
}

bool issue(const AcmeConfig& cfg, const AcmeSite& site, AcmeChallenges& challenges, ErrorLog& log,
           std::string& error, std::chrono::seconds& asked, const std::atomic<bool>& stop) {
    Session s(cfg, log, asked, stop);
    if (!s.open(fs::path(cfg.storage) / "account.key", error)) return false;

    json::Value order = json::Value::object();
    json::Value ids = json::Value::array();
    for (const auto& n : site.names) ids.push(json::Value::object().set("type", "dns").set("value", n));
    order.set("identifiers", std::move(ids));
    HttpReply r;
    if (!s.post(s.new_order(), order.dump(), r, error)) return false;
    if (r.status != 201) {
        error = "newOrder: " + Session::problem(r);
        return false;
    }
    const std::string order_url = r.location;
    json::Value o;
    if (!json::parse(r.body, o, error)) return false;
    const std::string finalize_url(o.get("finalize"));

    // One HTTP-01 challenge per authorization; tokens are published for the whole order.
    std::vector<std::string> tokens;
    auto cleanup = [&] {
        for (const auto& t : tokens) challenges.remove(t);
    };
    bool ok = true;
    for (const auto& auth_url : o["authorizations"].items()) {
        if (!auth_url.is_string()) continue;
        HttpReply ar;
        json::Value a;
        if (!s.post(auth_url.str(), "", ar, error) || ar.status != 200 || !json::parse(ar.body, a, error)) {
            if (error.empty()) error = "authorization: " + Session::problem(ar);
            ok = false;
            break;
        }
        const std::string name(a["identifier"].get("value"));
        if (a.get("status") == "valid") continue;
        std::string challenge_url, token;
        for (const auto& c : a["challenges"].items())
            if (c.get("type") == "http-01") {
                challenge_url = c.get("url");
                token = c.get("token");
            }
        if (token.empty()) {
            error = name + ": the CA offers no http-01 challenge";
            ok = false;
            break;
        }
        challenges.add(token, token + "." + s.thumbprint());
        tokens.push_back(token);
        HttpReply cr;
        if (!s.post(challenge_url, "{}", cr, error)) {
            ok = false;
            break;
        }
        if (cr.status != 200) {
            error = name + ": challenge: " + Session::problem(cr);
            ok = false;
            break;
        }
        json::Value result;
        if (!poll(s, auth_url.str(), Polled::validation, "", result, error)) {
            ok = false;
            break;
        }
        if (result.get("status") != "valid") {
            std::string detail;
            for (const auto& c : result["challenges"].items())
                if (c.get("type") == "http-01") detail = c["error"].get("detail");
            error = name + ": validation " + std::string(result.get("status")) + (detail.empty() ? "" : ": " + detail);
            ok = false;
            break;
        }
        log.info("acme: " + name + " validated (http-01)");
    }
    if (!ok) {
        cleanup();
        return false;
    }

    // Finalize with a CSR for a fresh key, wait for the certificate, download the chain.
    Pkey key = generate_key();
    const std::string csr = key ? make_csr(key.get(), site.names, error) : std::string();
    if (csr.empty()) {
        cleanup();
        return false;
    }
    HttpReply fr;
    if (!s.post(finalize_url, json::Value::object().set("csr", csr).dump(), fr, error) ||
        (fr.status != 200 && (error = "finalize: " + Session::problem(fr), true))) {
        cleanup();
        return false;
    }
    json::Value done;
    if (!poll(s, order_url, Polled::order, fr.retry_after, done, error)) {
        cleanup();
        return false;
    }
    cleanup();
    if (done.get("status") != "valid" || done.get("certificate").empty()) {
        error = "order ended " + std::string(done.get("status"));
        return false;
    }
    HttpReply cert;
    if (!s.post(std::string(done.get("certificate")), "", cert, error)) return false;
    if (cert.status != 200 || cert.body.find("-----BEGIN CERTIFICATE-----") == std::string::npos) {
        error = "certificate download: " + Session::problem(cert);
        return false;
    }
    return write_file(site.key, key_to_pem(key.get()), 0600, error) && write_file(site.cert, cert.body, 0644, error);
}

}  // namespace acme

// ---- AcmeManager ----

AcmeManager::~AcmeManager() { stop(); }

void AcmeManager::start(asio::io_context& ctx, const AcmeConfig& cfg, std::vector<AcmeSite> sites,
                        std::function<void()> on_renewed) {
    ctx_ = &ctx;
    timer_ = std::make_unique<asio::steady_timer>(ctx);
    on_renewed_ = std::move(on_renewed);
    update(cfg, std::move(sites));
}

static const AcmeSite* site_of(const std::vector<AcmeSite>& sites, const std::filesystem::path& cert) {
    const auto it = std::find_if(sites.begin(), sites.end(), [&](const AcmeSite& s) { return s.cert == cert; });
    return it == sites.end() ? nullptr : &*it;
}

void AcmeManager::update(const AcmeConfig& cfg, std::vector<AcmeSite> sites) {
    if (cfg.directory != cfg_.directory) failures_.clear();
    std::erase_if(failures_, [&](const auto& f) {
        const AcmeSite *was = site_of(sites_, f.first), *is = site_of(sites, f.first);
        return !was || !is || was->names != is->names;
    });
    cfg_ = cfg;
    sites_ = std::move(sites);
    if (!sites_.empty()) check();
}

bool AcmeManager::renew_now(const std::filesystem::path& cert) {
    if (!site_of(sites_, cert)) return false;
    forced_.push_back(cert.string());
    check();
    return true;
}

// Called from Server::stop() while worker 0's io_context is alive, and again from the
// destructor after the workers are gone: the timer is released the first time so the
// second call never touches a dead io_context (found by ASan at shutdown).
void AcmeManager::stop() {
    stopped_ = true;
    if (timer_) {
        timer_->cancel();
        timer_.reset();
    }
    if (worker_.joinable()) worker_.join();  // an order on its way ends within timed_io::kStopCheck
}

void AcmeManager::arm(std::chrono::seconds delay) {
    timer_->expires_after(delay);
    timer_->async_wait([this](const asio::error_code& ec) {
        if (!ec && !stopped_) check();
    });
}

void AcmeManager::check() {
    if (busy_ || stopped_ || !ctx_) return;
    const auto now = std::chrono::steady_clock::now();
    struct Due {
        AcmeSite site;
        int failed;  // orders in a row before this one; none counted when a person asks for it (renew_now)
    };
    std::vector<Due> due;
    for (const auto& site : sites_) {
        const auto failed = failures_.find(site.cert.string());
        const bool forced = std::find(forced_.begin(), forced_.end(), site.cert.string()) != forced_.end();
        if (!forced && failed != failures_.end() && now < failed->second.next) continue;
        std::string why;
        if (forced) why = "requested";
        if (forced || acme::needs_renewal(site.cert, site.names, Clock::now(), why)) {
            log_.info("acme: ordering a certificate for " + site.names.front() + " (" + why + ")");
            due.push_back({site, forced || failed == failures_.end() ? 0 : failed->second.in_a_row});
        }
    }
    if (due.empty()) {
        arm(acme::retry_unit());
        return;
    }
    forced_.clear();
    busy_ = true;
    if (worker_.joinable()) worker_.join();
    // An order that throws is that site's failure, and a thread that cannot be made waits its hour:
    // either ended the server (the memory-safety review of 2026-11-19, M19).
    try {
        worker_ = std::thread([this, due = std::move(due), cfg = cfg_] {
            struct Result {
                AcmeSite site;
                bool ok;
                Failure failure;
            };
            std::vector<Result> results;
            for (const auto& [site, failed] : due) {
                if (stopped_) return;  // the next start orders what is still due
                std::string error;
                std::chrono::seconds asked{};
                bool ok = false;
                try {
                    ok = acme::issue(cfg, site, challenges_, log_, error, asked, stopped_);
                } catch (const std::exception& e) {
                    error = std::string("internal error: ") + e.what();
                } catch (...) {
                    error = "internal error: an exception of no known type";
                }
                if (!ok && stopped_) {
                    log_.info("acme: " + site.names.front() + ": the server stops, and this order with it");
                    return;
                }
                const std::chrono::seconds wait = acme::retry_delay(failed + 1, asked);
                const auto hours = std::chrono::ceil<std::chrono::hours>(wait).count();
                if (ok) log_.warn("acme: certificate issued for " + site.names.front() + " -> " + site.cert.string());
                else log_.error("acme: " + site.names.front() + ": " + error + " (next try in " + (hours == 1 ? "an hour)" : std::to_string(hours) + " hours)"));
                results.push_back({site, ok, {Clock::now(), std::move(error), std::chrono::steady_clock::now() + wait, failed + 1}});
            }
            asio::post(*ctx_, [this, results = std::move(results)] {
                busy_ = false;
                bool renewed = false;
                for (const auto& [site, ok, failure] : results) {
                    const AcmeSite* now_is = site_of(sites_, site.cert);
                    renewed = renewed || ok;
                    if (ok) failures_.erase(site.cert.string());
                    else if (now_is && now_is->names == site.names) failures_[site.cert.string()] = failure;  // of what is still wanted
                }
                if (stopped_) return;
                if (renewed && on_renewed_) on_renewed_();
                check();  // sites added meanwhile; a failure waits at least its hour, so this cannot spin
            });
        });
    } catch (const std::system_error& e) {
        busy_ = false;
        log_.error(std::string("acme: no thread could be started for the orders: ") + e.what() + " (retry in an hour)");
        arm(std::chrono::hours(1));
    }
}

}  // namespace agensio

#else  // without OpenSSL there is nothing to order; the manager only has to exist

namespace agensio {
AcmeManager::~AcmeManager() = default;
void AcmeManager::stop() {}
}  // namespace agensio

#endif  // AGENSIO_HAS_TLS
