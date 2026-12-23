#include "control/preset_copy.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <utility>

#include "core/headers.hpp"
#include "core/refuse.hpp"

namespace agensio::control {

namespace {

namespace fs = std::filesystem;

bool contains(const std::vector<std::string>& v, std::string_view s) { return std::find(v.begin(), v.end(), s) != v.end(); }

std::vector<std::string> strings_of(const json::Value& v) {
    std::vector<std::string> out;
    for (const auto& e : v.items())
        if (e.is_string()) out.emplace_back(e.str());
    return out;
}

json::Value list_of(const std::vector<std::string>& v) {
    json::Value a = json::Value::array();
    for (const auto& s : v) a.push(s);
    return a;
}

// The preset's patterns the site has to write itself: app = "php", which a copy stands on, brings the others.
std::vector<std::string> own_patterns(const std::string& preset) {
    const std::vector<std::string> base = preset_patterns("php");
    std::vector<std::string> out;
    for (std::string& text : preset_patterns(preset))
        if (!contains(base, text)) out.push_back(std::move(text));
    return out;
}

// Whether the site says itself what Cache-Control the files of `dir` get, as the loader judges a preset's rule
// against the written ones (add_given_rules): rules.cache, or a plain prefix rule there that names the field.
bool names_lifetime(const SiteSpec& spec, std::string_view dir) {
    const auto bare = [](std::string_view p) { return p.size() > 1 && p.ends_with('/') ? p.substr(0, p.size() - 1) : p; };
    for (const auto& c : spec.rules["cache"].items())
        if (Headers::iequals(bare(c.get("path")), bare(dir))) return true;
    for (const auto& r : spec.response_headers.items()) {
        if ((r["match"].is_string() && r.get("match") != "prefix") || r["endings"].is_array() || !Headers::iequals(bare(r.get("path")), bare(dir))) continue;
        for (const char* k : {"set", "default"})
            for (const auto& f : r[k].members())
                if (Headers::iequals(f.first, "cache-control")) return true;
        for (const auto& n : r["remove"].items())
            if (n.is_string() && Headers::iequals(n.str(), "cache-control")) return true;
    }
    return false;
}

}  // namespace

std::string preset_copy_refusal(const json::Value& from_preset) {
    const std::string name(from_preset.is_string() ? from_preset.str() : std::string());
    if (copyable_preset(name)) return "";
    if (name == "php" || name == "static")
        return "from_preset: app = \"" + name + "\" is what a site's own rules stand on, so there is nothing to copy: give app: \"" + name + "\" and the rules the site needs";
    const std::vector<std::string> apps = app_presets();
    if (contains(apps, name))
        return "from_preset: the " + name + " preset is more than its rules (its tasks and its unit belong to app = \"" + name +
               "\"), so a copy would lose them: give app: \"" + name + "\" and add the site's own rules to it";
    return "from_preset names the preset the site gets its own copy of: wordpress, laravel, drupal or grav";
}

std::string copy_preset(const std::string& preset, const json::Value& body, const Config& cfg, SiteSpec& spec, std::vector<Decision>& needs) {
    const std::vector<std::string> patterns = own_patterns(preset);
    const PresetRules from = preset_rules(preset).value_or(PresetRules{});
    const bool again = spec.copied_from.preset == preset;
    json::Value rules = spec.rules.is_object() ? spec.rules : json::Value::object();
    std::vector<std::string> refuse = strings_of(rules["refuse"]);
    const std::size_t own = refuse.size();
    for (const std::string& text : patterns)
        if (!contains(refuse, text) && !(again && contains(spec.copied_from.refuse, text))) refuse.push_back(text);
    rules.set("refuse", list_of(refuse));
    if (refuse.size() > refuse::kMaxPatterns)
        return "from_preset: rules.refuse with the " + preset + " preset's patterns comes to " + std::to_string(refuse.size()) + ", at most " + std::to_string(refuse::kMaxPatterns) +
               "; shorten the site's own list, which has " + std::to_string(own);
    if (!again) {
        // The scripts: the site's own list where it has one, always with the scripts the preset runs by name.
        std::vector<std::string> entries = strings_of(rules["entry_points"]);
        if (entries.empty() && rules["script_dirs"].is_null() && !from.script_dirs.empty()) rules.set("script_dirs", list_of(from.script_dirs));
        for (const std::string& e : from.entry_points)
            if (!contains(entries, e)) entries.push_back(e);
        if (!entries.empty()) rules.set("entry_points", list_of(entries));
        if (from.front_controller && rules.get("front_controller").empty()) rules.set("front_controller", "/index.php");
        if (!from.only_endings.empty()) {
            json::Value only = json::Value::array();
            for (const auto& o : rules["only_endings"].items()) only.push(o);
            for (const auto& [dir, endings] : from.only_endings) {
                const bool own = std::any_of(only.items().begin(), only.items().end(), [&](const json::Value& o) { return o.get("path") == dir; });
                if (!own) only.push(json::Value::object().set("path", dir).set("endings", list_of(endings)));
            }
            rules.set("only_endings", only);
        }
        // The lifetimes are rules.cache's, where a missing file is a 404 as it is under the preset. One of the
        // site's own that meets a directory whose files the application makes on request (Drupal's image
        // styles) becomes the header rule alone: no preset's location keeps the front controller there now.
        json::Value cache = json::Value::array();
        for (const auto& c : rules["cache"].items()) {
            const std::string_view p = c.get("path");
            const bool made = std::any_of(from.directories.begin(), from.directories.end(),
                                          [&](const auto& d) { return d.second && (p.starts_with(d.first) || std::string_view(d.first).starts_with(p)); });
            if (made) spec.response_headers.push(cache_header_rule(c));
            else cache.push(c);
        }
        for (const auto& [dir, value] : from.lifetimes) {
            if (names_lifetime(spec, dir)) continue;
            json::Value entry = json::Value::object().set("path", dir).set("max_age", std::strtod(value.c_str() + value.find("max-age=") + 8, nullptr));
            if (value.ends_with("immutable")) entry.set("immutable", true);
            cache.push(std::move(entry));
        }
        rules.set("cache", cache);
        for (const std::string& p : preset_login_paths(preset))
            if (!contains(spec.login_paths, p)) spec.login_paths.push_back(p);
        if (spec.login_paths.size() > 16)
            return "from_preset: login_paths with the " + preset + " preset's come to " + std::to_string(spec.login_paths.size()) + ", at most 16; shorten the site's list";
        if (preset == "laravel" && spec.env_file.empty()) spec.env_file = ".env";
        // The directory served: the preset looks for its own at every load, a copy has it written down.
        std::error_code ec;
        if (!spec.served_dir.empty() || !body["served_dir"].is_null()) {
        } else if (from.subdir_required) {
            spec.served_dir = from.subdir;
        } else if (!from.subdir.empty() && !spec.root.empty()) {
            if (fs::is_regular_file(fs::path(spec.root) / from.subdir / "index.php", ec)) spec.served_dir = from.subdir;
            else if (!fs::is_regular_file(fs::path(spec.root) / "index.php", ec))
                needs.push_back(Decision{"served_dir",
                                         "Which directory of the project does the site serve? (a Composer project of " + preset + " serves its " + from.subdir +
                                             "/, an unpacked release its own directory, \"\"; neither is there yet)",
                                         from.subdir, {from.subdir, ""}});
        }
    }
    spec.copied_from = {preset, AGENSIO_VERSION, patterns};
    json::Value normalised;
    if (const std::string bad = check_rules(rules, spec, normalised, &cfg); !bad.empty())
        return "from_preset: the site's rules together with the " + preset + " preset's: " + bad;
    spec.rules = normalised;
    return "";
}

bool refusal_covered(const std::vector<std::string>& patterns, const std::string& path) {
    if (contains(patterns, path)) return true;
    if (path.find('*') != std::string::npos) return false;
    const bool anchored = path.starts_with('/');
    return std::any_of(patterns.begin(), patterns.end(), [&](const std::string& text) {
        if (!anchored && text.starts_with('/')) return false;  // a name lies in any directory
        RefusePattern p;
        return refuse::compile(text, p).empty() && refuse::matches(p, anchored ? path : "/" + path);
    });
}

std::vector<std::string> preset_copy_behind(const SiteSpec& spec) {
    std::vector<std::string> out;
    if (spec.app != "php" || !copyable_preset(spec.copied_from.preset)) return out;
    std::vector<std::string> now = strings_of(spec.rules["refuse"]);
    for (std::string& text : preset_patterns(spec.app)) now.push_back(std::move(text));
    for (const std::string& text : own_patterns(spec.copied_from.preset))
        if (!contains(spec.copied_from.refuse, text) && !refusal_covered(now, text)) out.push_back(text);
    return out;
}

std::string copy_summary(const std::string& preset, const SiteSpec& before, const SiteSpec& after, const CopyCheck& check) {
    if (!check.refused.empty() || !check.questions.empty()) {
        std::string out = "The copy " + (preset.empty() ? std::string() : "of the " + preset + " preset ") + (check.refused.empty() ? "needs an answer first" : "cannot be made") + ". Nothing was changed" +
                          (check.served ? " and the site keeps working as it is now.\n" : ".\n");
        if (!check.refused.empty()) out += "\n  " + check.refused + "\n";
        for (const std::string& q : check.questions) out += "\n  " + q + "\n";
        return out;
    }
    std::string out = "Nothing was changed. What the copy of the " + preset + " preset would do to " + before.domain + ":\n\n";
    std::string added;  // what the site's own list gains
    const std::vector<std::string> had = strings_of(before.rules["refuse"]);
    for (const std::string& p : strings_of(after.rules["refuse"]))
        if (!contains(had, p)) added += (added.empty() ? "" : ", ") + p;
    const bool again = before.copied_from.preset == preset;
    if (!check.served) out += "The site is not served now, its file being set aside. With the copy it loads again.\n";
    else if (again && added.empty()) out += "The site keeps working. It is a copy of this preset already and lacks nothing: the copy changes none of its answers.\n";
    else if (again) out += "The site keeps working. It is a copy of this preset already, and what the preset refuses since is added, so that a file they name is a 404: " + added + "\n";
    else if (application(before) == preset) out += "The site keeps working. What the preset keeps back stays back; a few other answers differ (docs/configuration.md 15 lists them).\n";
    else out += "The site stays up, but what it runs and what it refuses changes: it gets the rules of the " + preset + " preset beside its own, where it has " +
                (before.copied_from.preset.empty() ? "app = \"" + before.app + "\"" : "a copy of the " + before.copied_from.preset + " preset") + " now. Its files have to be " + preset + "'s.\n";
    if (!check.also.empty()) {
        out += "\nThe same command changes more than the rules, which nothing here speaks of:";
        for (const std::string& field : check.also) out += (&field == &check.also.front() ? " " : ", ") + field;
        out += ".\n";
    }
    if (check.later.empty()) {
        out += "\nThe copy brings nothing new to look at.\n";
    } else {
        out += "\nTo look at later, the copy changes none of it:\n";
        for (const AccessNotice& n : check.later) out += "  - " + n.text + "\n" + (n.fix.empty() ? "" : "    Suggestion: " + n.fix + "\n");
    }
    if (!check.approval.empty()) {
        out += "\nThe copy waits for a person's approval:\n";
        for (const std::string& why : check.approval) out += "  - " + why + "\n";
    }
    if (!again || !added.empty() || !check.also.empty())
        out += std::string("\nTo make the ") + (again && added.empty() ? "other changes" : "copy") + ": the same command with --yes (an agent: confirm true, once the user agreed).\n";
    return out;
}

std::vector<AccessNotice> new_notices(const Config& now, const Config& then, const std::string& site) {
    const std::vector<AccessNotice> before = access_notices(now);
    std::vector<AccessNotice> out;
    for (AccessNotice& n : access_notices(then))
        if (n.site == site && std::none_of(before.begin(), before.end(), [&](const AccessNotice& b) { return b.site == site && b.code == n.code && b.text == n.text; }))
            out.push_back(std::move(n));
    return out;
}

json::Value copied_openings(const SiteSpec& spec, bool passwords) {
    json::Value out = json::Value::array();
    if (spec.copied_from.preset != "wordpress" || !spec.rules.is_object()) return out;
    std::vector<PathRule> rules;
    const json::Value admin = passwords ? json::Value() : admin_rules(spec);  // the views below refer into it
    for (const json::Value* list : {passwords ? &spec.rules["auth"] : &spec.rules["restricted"], &admin})
        for (const auto& r : list->items()) {
            const std::string_view path = r.get("path");
            const bool everyone = !passwords && !r["allow"].items().empty() && r["allow"].items().front().str() == "any";
            rules.push_back({path, r.get("match") == "exact", passwords ? r["open"].boolean() : everyone && path != "/"});
        }
    for (const PathRule& o : wordpress_openings(rules)) {
        json::Value rule = json::Value::object().set("path", o.path);
        if (o.exact) rule.set("match", "exact");
        out.push(std::move(rule));
    }
    return out;
}

}  // namespace agensio::control
