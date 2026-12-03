#include "control/binaries.hpp"

#include "config.hpp"
#include "file.hpp"

namespace agensio::control {

namespace {
constexpr std::size_t kLedgerMax = 1024 * 1024;

json::Value to_json(const ApprovedBinary& b) {
    return json::Value::object().set("sha256", b.sha256).set("identity", b.identity).set("path", b.path).set("size", b.size)
        .set("approved_at", b.approved_at).set("approved_by", b.approved_by).set("how", b.how);
}
}  // namespace

std::filesystem::path binary_ledger_path(const Config& cfg) { return std::filesystem::path(cfg.state_dir) / ".server" / "approved-binaries"; }

json::Value BinaryLedger::all() const {
    std::string text;
    json::Value v;
    std::string err;
    if (!read_regular_file(file_.string(), kLedgerMax, text) || !json::parse(text, v, err) || !v.is_object()) return json::Value::object();
    return v;
}

std::optional<ApprovedBinary> BinaryLedger::find(std::string_view site) const {
    const json::Value v = all();
    const json::Value& e = v[std::string(site)];
    if (!e.is_object() || e.get("sha256").size() != 64) return std::nullopt;
    ApprovedBinary b;
    b.sha256 = std::string(e.get("sha256"));
    b.identity = std::string(e.get("identity"));
    b.path = std::string(e.get("path"));
    b.size = e["size"].num();
    b.approved_at = std::string(e.get("approved_at"));
    b.approved_by = std::string(e.get("approved_by"));
    b.how = std::string(e.get("how"));
    return b;
}

std::string BinaryLedger::record(std::string_view site, const ApprovedBinary& b) const {
    json::Value v = all();
    v.set(std::string(site), to_json(b));
    return write_file_atomic(file_.string(), v.dump() + "\n", 0600);
}

std::string BinaryLedger::forget(std::string_view site) const {
    const json::Value v = all();
    if (v[std::string(site)].is_null()) return "";
    json::Value out = json::Value::object();
    for (const auto& [k, e] : v.members())
        if (k != site) out.set(k, e);
    return write_file_atomic(file_.string(), out.dump() + "\n", 0600);
}

}  // namespace agensio::control
