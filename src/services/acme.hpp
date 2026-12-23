// Automatic certificates (H3): an ACME v2 client (RFC 8555) with the HTTP-01 challenge.
// The manager runs on worker 0's loop and does the network work on its own thread with
// blocking calls: it is management traffic a few times a year, never on the request path.
// The dispatcher answers /.well-known/acme-challenge/<token> from `AcmeChallenges`; a new
// certificate is picked up through the reload path (H1), so no request is interrupted.
#pragma once

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <asio.hpp>

#include "config.hpp"
#include "services/log.hpp"

struct x509_st;  // OpenSSL's X509

namespace agensio {

// Tokens of the orders in flight. Read by any worker, written by the manager thread.
class AcmeChallenges {
public:
    void add(std::string token, std::string key_authorization) {
        std::lock_guard lock(mutex_);
        tokens_[std::move(token)] = std::move(key_authorization);
    }
    void remove(const std::string& token) {
        std::lock_guard lock(mutex_);
        tokens_.erase(token);
    }
    // Copies the key authorization for `token` into `out`; false when unknown. Only reached
    // for targets under the challenge prefix, so the lock never touches ordinary requests.
    bool lookup(std::string_view token, std::string& out) const {
        std::lock_guard lock(mutex_);
        auto it = tokens_.find(token);
        if (it == tokens_.end()) return false;
        out = it->second;
        return true;
    }

private:
    mutable std::mutex mutex_;
    std::map<std::string, std::string, std::less<>> tokens_;
};

// One certificate we manage: the names it covers and where its files live.
struct AcmeSite {
    std::vector<std::string> names;  // the site's server_names
    std::filesystem::path dir;       // <storage>/<first name>
    std::filesystem::path key;       // dir/key.pem
    std::filesystem::path cert;      // dir/fullchain.pem
};

namespace acme {

// The sites with `tls = "auto"`, one entry per certificate directory.
std::vector<AcmeSite> sites_of(const Config& cfg);

// Creates the storage tree and a self-signed placeholder for every site without a
// certificate yet, so the TLS listeners can start before the first order completes. With
// `uid`/`gid` set (started as root with server.user) the tree is handed to that account so
// renewals still work after the privilege drop. Throws on failure.
void prepare_storage(const Config& cfg, const std::vector<AcmeSite>& sites, int uid, int gid);

// The names a certificate covers, as a client checks one (RFC 6125 6.4.4; what OpenSSL 3's
// X509_check_host and X509_check_ip do by default, held to OpenSSL's matcher under that rule by the
// unit test on OpenSSL 3 and 4; OpenSSL 4 and browsers read no CN at all, RFC 9525): the DNS names and IP
// addresses of its subjectAltName in their order, an address as the stack prints it, and, only when
// the subjectAltName holds no DNS name, each of the subject's commonNames, read as text whatever its
// encoding, that has the form of a host name ("*.example.com" too; every one and as text since
// 0.1.0-alpha.147, the first one's raw bytes before). The one reader of a certificate's names: what a TLS connection answers
// for (CertNames, the 421 rule) and what sites_list and site_show print are this list. Until
// 0.1.0-alpha.146 the server counted the CN beside the subjectAltName's names and the listing read the
// DNS names alone, so a certificate without a subjectAltName was served for its CN and listed as
// naming nothing (the alpha.145 report's O3).
std::vector<std::string> certificate_names(const x509_st* cert);

// What a certificate file says: issuer, names (certificate_names), validity, whether it is our placeholder.
struct CertInfo {
    std::string issuer;
    std::vector<std::string> names;
    std::chrono::system_clock::time_point not_before;
    std::chrono::system_clock::time_point not_after;
    bool placeholder = false;
    std::string fingerprint;  // SHA-256 of the DER, hex: tells two certificates apart
};
bool certificate_info(const std::filesystem::path& cert, CertInfo& out, std::string& error);
// The same of a certificate in memory (what a listener serves, the certificate work's step T2).
bool certificate_info_of(const x509_st* cert, CertInfo& out, std::string& error);

// True when the certificate at `cert` should be (re)issued for `names`: missing, unreadable,
// our placeholder, not covering every name, or less than a third of its lifetime left.
// `why` says which.
bool needs_renewal(const std::filesystem::path& cert, const std::vector<std::string>& names,
                   std::chrono::system_clock::time_point now, std::string& why);
// The renewal rule alone, unit tested: renew once a third of the lifetime is left.
bool renewal_due(std::chrono::system_clock::time_point not_before, std::chrono::system_clock::time_point not_after,
                 std::chrono::system_clock::time_point now) noexcept;

// Runs one order end to end (account, order, HTTP-01 for every name, finalize, download)
// and writes the site's key and chain. Blocking; meant for the manager's thread. After a failure
// `asked` is how long the CA's last answer asked to wait (retry_after), 0 for nothing (or for a validation's
// interval, which is only a suggestion). Once `stop` is set it
// fails at once, whatever it waits for but the lookup of the CA's name.
bool issue(const AcmeConfig& cfg, const AcmeSite& site, AcmeChallenges& challenges, ErrorLog& log,
           std::string& error, std::chrono::seconds& asked, const std::atomic<bool>& stop);

// A Retry-After (RFC 9110 10.2.3: seconds or a date; a CA over a rate limit sends one, RFC 8555 6.6) as the
// time from `now`: at most seven days, so a wrong one cannot end the renewals, and 0 for one that does not read.
std::chrono::seconds retry_after(std::string_view value, std::chrono::system_clock::time_point now);
// How long after the `failures`th failed order in a row the next one goes out: an hour, twice as long each
// time, a day at most, or what the CA `asked` for when that is longer. Let's Encrypt's integration guide: a
// client backs off, to once a day per certificate at most; an order an hour for ever (until alpha.167) has it
// pause the account for a name that no longer resolves here after some fifty days (its rate limits page).
std::chrono::seconds retry_delay(int failures, std::chrono::seconds asked) noexcept;

// Pure helpers, unit tested.
std::string base64url(std::string_view bytes);
// JWS with ES256 over `protected_header` and `payload` (both already JSON text; the payload
// may be empty for POST-as-GET). `pem_key` is an EC P-256 private key in PEM.
std::string jws_sign(const std::string& pem_key, std::string_view protected_header, std::string_view payload,
                     std::string& error);
// The JWK of a PEM key and its RFC 7638 thumbprint (base64url of SHA-256 of the canonical JWK).
bool jwk_of(const std::string& pem_key, std::string& jwk_json, std::string& thumbprint, std::string& error);
bool jws_verify(const std::string& pem_key, std::string_view jws_json, std::string& error);  // tests only

}  // namespace acme

// Owns the schedule: an immediate check at start, then one an hour; every check orders
// the certificates that are due and not waiting after a failure (retry_delay; one thread, sites
// one after the other), and when at least one was written `on_renewed` runs on the loop that
// started the manager.
class AcmeManager {
public:
    explicit AcmeManager(ErrorLog& log) : log_(log) {}
    ~AcmeManager();

    AcmeChallenges& challenges() noexcept { return challenges_; }

    // On `ctx`'s thread. `update` replaces the configuration and the sites (reload) and
    // checks at once when no order is running; a site whose names changed, and every site when the
    // CA did, waits for no earlier failure: what is ordered is another thing.
    void start(asio::io_context& ctx, const AcmeConfig& cfg, std::vector<AcmeSite> sites,
               std::function<void()> on_renewed);
    void update(const AcmeConfig& cfg, std::vector<AcmeSite> sites);
    // Orders `cert` again now, whatever its state; false when no managed site has it.
    bool renew_now(const std::filesystem::path& cert);
    // Ends the order on its way and waits for its thread: worker 0 serves nobody meanwhile, so nothing here may take long.
    void stop();
    // The last failed order of each certificate (by its path) since the start, with the CA's or the
    // network's error, and when the next may go out; a success clears it. On worker 0's loop, where
    // health asks (step T2).
    struct Failure {
        std::chrono::system_clock::time_point at;
        std::string error;
        std::chrono::steady_clock::time_point next;
        int in_a_row = 0;  // counted from the last success or cert-renew
    };
    const std::map<std::string, Failure>& failures() const noexcept { return failures_; }

private:
    void check();
    void arm(std::chrono::seconds delay);

    ErrorLog& log_;
    asio::io_context* ctx_ = nullptr;
    std::unique_ptr<asio::steady_timer> timer_;
    AcmeConfig cfg_;
    std::vector<AcmeSite> sites_;
    std::map<std::string, Failure> failures_;  // by cert path
    std::vector<std::string> forced_;  // cert paths to order at the next check regardless
    std::function<void()> on_renewed_;
    AcmeChallenges challenges_;
    std::thread worker_;  // not jthread: libc++ (macOS) ships it only as experimental
    bool busy_ = false;
    std::atomic<bool> stopped_{false};  // read by worker_ too: a stop ends the order it is on
};

}  // namespace agensio
