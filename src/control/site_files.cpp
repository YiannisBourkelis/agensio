#include "control/site_files.hpp"

#include <cstdint>
#include <cstdio>
#include <string_view>

#include "config.hpp"
#include "file.hpp"

namespace agensio::control {

namespace fs = std::filesystem;

namespace {

constexpr std::string_view kSumLine = "# agensio:sum ";

bool there(const fs::path& p) {  // a link counts, wherever it leads
    std::error_code ec;
    return fs::exists(fs::symlink_status(p, ec));
}

fs::path with(const fs::path& file, const char* ending) { return file.string() + ending; }

// FNV-1a: for a person's change, not for somebody who means to hide one, who could write the sum too.
std::string sum_of(std::string_view text) {
    std::uint64_t h = 14695981039346656037ull;
    for (const char c : text) h = (h ^ static_cast<unsigned char>(c)) * 1099511628211ull;
    char out[17];
    std::snprintf(out, sizeof out, "%016llx", static_cast<unsigned long long>(h));
    return out;
}

}  // namespace

bool SiteFileChange::create(const Path& file, const std::string& text, std::string& error) {
    for (const Path& p : {file, with(file, ".disabled")})
        if (there(p)) {
            error = p.string() + " is there already";
            return false;
        }
    std::error_code ec;
    fs::create_directories(file.parent_path(), ec);
    error = write_file_atomic(file.string(), text, 0640);
    if (!error.empty()) return false;
    steps_.push_back({file, file, true, {}});
    return true;
}

bool SiteFileChange::replace(const Path& file, const std::string& text, std::string& error) {
    Step step{file, file, false, {}};
    if (!read_site_file(file, step.text)) {
        error = "cannot read " + file.string();
        return false;
    }
    error = write_file_atomic(with(file, ".bak").string(), step.text, 0640);
    if (error.empty()) error = write_file_atomic(file.string(), text, 0640);
    if (!error.empty()) return false;
    steps_.push_back(std::move(step));
    return true;
}

bool SiteFileChange::move(const Path& from, const Path& to, std::string& error) {
    if (there(to)) {
        error = to.string() + " is there already";
        return false;
    }
    return set_aside(from, to, error);
}

bool SiteFileChange::set_aside(const Path& file, const Path& bak, std::string& error) {
    std::error_code ec;
    fs::rename(file, bak, ec);
    if (ec) {
        error = "cannot rename " + file.string() + " to " + bak.string() + ": " + ec.message();
        return false;
    }
    steps_.push_back({file, bak, false, {}});
    return true;
}

std::string SiteFileChange::undo() {
    std::string left;
    const auto say = [&left](const std::string& what) { left += (left.empty() ? "" : "; ") + what; };
    for (; !steps_.empty(); steps_.pop_back()) {
        const Step& s = steps_.back();
        std::error_code ec;
        if (s.made) {
            fs::remove(s.now, ec);
            if (ec) say(s.now.string() + " could not be removed: " + ec.message());
        } else if (s.was != s.now) {
            fs::rename(s.now, s.was, ec);
            if (ec) say(s.was.string() + " is still " + s.now.string() + ": " + ec.message());
        } else {
            // The .bak when it is still this text: a disk with no room left takes a rename.
            std::string bak;
            if (read_site_file(with(s.was, ".bak"), bak) && bak == s.text) fs::rename(with(s.was, ".bak"), s.was, ec);
            else ec = std::make_error_code(std::errc::no_such_file_or_directory);
            if (!ec) continue;
            if (const std::string why = write_file_atomic(s.was.string(), s.text, 0640); !why.empty()) say(why);
        }
    }
    return left;
}

std::string with_sum(std::string text) {
    return text + std::string(kSumLine) + sum_of(text) + " tells site-update that the lines above are as it wrote them\n";
}

bool changed_by_hand(const fs::path& file) {
    std::string text;
    if (!read_site_file(file, text)) return false;
    const std::size_t at = text.rfind("\n" + std::string(kSumLine));
    if (at == std::string::npos) return false;
    return text != with_sum(text.substr(0, at + 1));
}

}  // namespace agensio::control
