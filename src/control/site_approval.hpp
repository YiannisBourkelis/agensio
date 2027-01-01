// What a change of a site waits for a person's code for (docs/design-site-operations.md 27.2): the site before and after,
// compared. What is judged is the site that would be written, never the request's text (0.1.0-alpha.176: a value written
// another way, a rule of the same path that covers less, passed the comparison of texts).
#pragma once

#include <string>
#include <vector>

#include "control/approvals.hpp"
#include "control/sites.hpp"

namespace agensio::control {

// What the comparison needs from outside the two sites.
struct SiteChangeFacts {
    RootState root = RootState::empty;  // root_state of a new static, PHP or application site's root
    bool port_assigned = false;         // [control] app_ports gave the application its port: nobody named it
    bool unseen_locations = true;       // the site may have locations that `before` does not show: root's additions, or nobody looked
};

// Why the change from `before` (null: a new site) to `after` waits, in the server's words, each one line; empty when it
// does not. `cfg` holds root's [addresses] and the server's own addresses and proxies.
std::vector<std::string> site_approval_reasons(const SiteSpec* before, const SiteSpec& after, const Config& cfg, const SiteChangeFacts& facts = {});

}  // namespace agensio::control
