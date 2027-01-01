// Certificate and key pairs loaded as the server loads them (design section 26, C3): the start, a
// reload, the certificate refresh, agensio -t and the control plane's view of the next reload
// (validate, health) share this code, so each says what the others do.
#pragma once

#include <ctime>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#ifdef AGENSIO_HAS_TLS
#include <asio/ssl/context.hpp>
#endif

#include "config.hpp"

namespace agensio {

// What a certificate naming `certificate` leaves out of a site's names, in words that follow "the certificate"; "" when
// it names them all ("*" is no name). The test is the 421 rule's own (CertNames::covers, RFC 9110 7.4, RFC 6125 6.4.3),
// so what is said and what is answered agree.
std::string certificate_gap(const std::vector<std::string>& server_names, const std::vector<std::string>& certificate);
inline constexpr const char* kCertificateNamesFix = "use a certificate with every name of the site, or tls = \"auto\"";
// What a certificate's dates say at `now` (RFC 5280 4.1.2.5: both ends count), in words that follow "the certificate": not
// valid yet, or not any more; empty between the two. A visitor's browser refuses both. `automatic`: how the fix names the
// other way, a site file's or a command's. `file`: judged from the file, which a running server may not have loaded.
struct CertificateDates {
    const char* code = "";  // certificate_not_yet_valid, certificate_expired
    std::string text, fix;
};
CertificateDates certificate_dates(std::time_t not_before, std::time_t not_after, std::time_t now, std::string_view automatic = "tls = \"auto\"",
                                   bool file = false);
// The one rule about a site's own certificate put in place before its first day (docs/tls.md 3.1): it does not take the
// place of one that is valid now. certificate_waiting with the words while that holds, else empty; the hourly check, a
// reload, a start and health all ask here.
CertificateDates certificate_waiting(std::time_t next_first, std::time_t served_first, std::time_t served_last, std::time_t now);

#ifdef AGENSIO_HAS_TLS
using CertificateSet = std::map<std::string, std::shared_ptr<asio::ssl::context>>;  // by "cert\nkey"
// One certificate and key pair from its files, as the start, a reload, the refresh and agensio -t
// load it: nullptr and why when it does not load (a file missing or unreadable, not PEM, a key that
// is not the certificate's).
std::shared_ptr<asio::ssl::context> load_certificate_pair(const TlsConfig& t, std::string& error);
// What cfg.user lacks to read a pair's files, each in brackets with root's commands (step T1); "" when it lacks nothing.
std::string server_lacks(const Config& cfg, const TlsConfig& t);
// The certificate step of the start, a reload and agensio -t (design section 26, C3): every TLS
// site's pair loaded once with `load` into `out`; a site whose pair does not load is set aside with
// its file (HeldBack::certificate), a carried one keeps `previous`'s material (said in `kept`).
// Throws for the main file's sites and when no site is left.
void isolate_certificates(Config& cfg, const Config* running, CertificateSet& out, const CertificateSet* previous,
                          const std::function<std::shared_ptr<asio::ssl::context>(const TlsConfig&, std::string&)>& load,
                          std::vector<std::string>& kept);
// The sites whose own certificate, as loaded in `loaded`, does not name every name of theirs (certificate_names_missing),
// is not valid yet or has expired. Not an automatic one, which is ordered for all of them and renewed by the server, nor a
// site whose pair is not in `loaded`. `file`: as certificate_dates.
std::vector<AccessNotice> certificate_notices(const Config& cfg, const CertificateSet& loaded, bool file = false);
// While a site's certificate on disk waits for its first day, the one served is in no file any more, so a restart needs a
// copy: certificate, chain and key in one PEM file beside the record of the site files served, 0600, the server's account's.
// There only while a pair waits.
std::filesystem::path kept_certificate_path(const Config& cfg, const TlsConfig& t);
std::string keep_certificate(const Config& cfg, const TlsConfig& t, asio::ssl::context& served);  // "" or why not
// The copy as a start takes it, null when there is none or it is not to be trusted: the start may be root and the directory
// is the server's account's, so no link is followed and only a file of that account, closed to others, is read.
std::shared_ptr<asio::ssl::context> kept_certificate(const Config& cfg, const TlsConfig& t);
void remove_kept_certificates(const Config& cfg, const std::vector<std::filesystem::path>& but);
#endif
// The certificate step without a server: each pair loaded as the start loads it (the alpha.64 report,
// finding 1), or with `running` as the next reload would (a served site whose pair no longer loads
// keeps its running version, validate and health). Not an automatic certificate still to be issued
// (the start or the reload writes a placeholder), and not a file this process may not read while the
// start may (-t not root, server.user another account): notes among what is returned name
// those (certificate_not_checked), beside certificate_notices. Throws as the start does.
std::vector<AccessNotice> check_certificates(Config& cfg, const Config* running = nullptr);
// Why a pair does not load as this server's next reload would load it, "" when it does (and in a build without
// TLS, which refuses the site itself); `fix` gets root's commands for what the server's account cannot read.
std::string certificate_problem(const Config& cfg, const TlsConfig& t, std::string& fix);

}  // namespace agensio
