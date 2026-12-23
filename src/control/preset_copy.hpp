// A site's own copy of a preset (from_preset, docs/design-refusals.md 10): app = "php" with every rule of the
// preset written as the site's own, so that one of them can be changed. Pure functions over the specification.
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"
#include "control/sites.hpp"
#include "services/json.hpp"

namespace agensio::control {

// Why a site cannot have its own copy of what `from_preset` names, and what to do instead; "" when it can.
std::string preset_copy_refusal(const json::Value& from_preset);
// Writes the preset into the site's own rules, beside what the site has, which wins: what the site would do on
// app = `preset`, written out. Copying the preset the site is a copy of already brings only what it refuses since.
// "" or the error; a decision the caller has to make goes to `needs`.
std::string copy_preset(const std::string& preset, const json::Value& body, const Config& cfg, SiteSpec& spec, std::vector<Decision>& needs);
// What the preset refuses now that the copy was made without and the site's own patterns do not cover.
std::vector<std::string> preset_copy_behind(const SiteSpec& spec);
// Whether a plain path or name is refused by one of `patterns`. One with a wildcard is compared by its text
// alone, since what covers it may cover it in part.
bool refusal_covered(const std::vector<std::string>& patterns, const std::string& path);
// The check before a copy (from_preset without confirm, 2026-12-23): what the person who asks for one is told before
// they decide. It changes and repairs nothing: whether the site keeps working, and suggestions for later.
struct CopyCheck {
    bool served = true;                  // the site answers now; false while its file is set aside
    std::string refused;                 // why the copy cannot be made; "" when it can
    std::vector<std::string> questions;  // what has to be answered first
    std::vector<AccessNotice> later;     // what -t and health would say of the site that they do not say now
    std::vector<std::string> approval;   // why the copy would wait for a person's code
    std::vector<std::string> also;       // the fields the same command changes beside the copy
};
std::string copy_summary(const std::string& preset, const SiteSpec& before, const SiteSpec& after, const CopyCheck& check);
// The notices of `site` in `then` that `now` does not have.
std::vector<AccessNotice> new_notices(const Config& now, const Config& then, const std::string& site);
// What stays open below a protected /wp-admin on a site that is a copy of WordPress: the rules the loader adds
// to a WordPress site (wordpress_openings), here written into the site's file. {path, match?}.
json::Value copied_openings(const SiteSpec& spec, bool passwords);

}  // namespace agensio::control
