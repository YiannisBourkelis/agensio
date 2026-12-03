// The binaries a person approved (docs/design-site-operations.md 28.10): per site, the checksum of the
// binary a Laravel Rust or Laravel Go site may run. The server's own file, <state_dir>/.server/
// approved-binaries (0600 in the server's 0700 directory): written when an approved install leaves a
// binary or an approved run of a new one succeeds, read before every run of a site's binary, and by
// health against the binary's identity on disk. A site's account never writes it.
#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include "services/json.hpp"

namespace agensio {
struct Config;
}

namespace agensio::control {

struct ApprovedBinary {
    std::string sha256;       // 64 hex digits
    std::string identity;     // "dev:ino:size:mtime_ns" of the file approved (sitebinary::Facts)
    std::string path;         // the site's directory and entry then
    double size = 0;
    std::string approved_at;  // UTC, ISO 8601
    std::string approved_by;  // the approver's name, or the approval's, as the audit log names it
    std::string how;          // "site_install", "task", "service"
};

// <state_dir>/.server/approved-binaries.
std::filesystem::path binary_ledger_path(const Config& cfg);

class BinaryLedger {
public:
    explicit BinaryLedger(std::filesystem::path file) : file_(std::move(file)) {}
    // The site's approved binary, if any. A file that is not a regular file, is larger than 1 MB or is not
    // the ledger's JSON reads as empty: nothing is approved.
    std::optional<ApprovedBinary> find(std::string_view site) const;
    // Records `b` as the site's, replacing any; written whole, 0600. "" or why.
    std::string record(std::string_view site, const ApprovedBinary& b) const;
    // The site's entry removed (a site deleted); "" or why.
    std::string forget(std::string_view site) const;
    // Every site's entry, {site: {...}}, for health.
    json::Value all() const;

private:
    std::filesystem::path file_;
};

}  // namespace agensio::control
