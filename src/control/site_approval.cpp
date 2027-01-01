#include "control/site_approval.hpp"

#include <algorithm>
#include <cctype>

#include "control/commands.hpp"
#include "control/preset_copy.hpp"
#include "core/access.hpp"
#include "core/log_exclude.hpp"
#include "services/files.hpp"

namespace agensio::control {

namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

// Whether a redirect to `host` keeps a site's visitors on it: the domain the site was made with, that name with or
// without its www., and names below it. Not an alias: whoever may write the redirect may add the alias too, so a host
// the site was only given a moment before sent its visitors away with nobody's code (2026-12-23). `host` is lower-case.
bool own_host(std::string_view site_domain, std::string_view host) {
    const std::string domain = lower(site_domain);
    return !domain.empty() && (host == domain || host.ends_with("." + domain) || domain == "www." + std::string(host));
}

std::vector<std::string> strings_of(const json::Value& v) {
    std::vector<std::string> out;
    for (const auto& e : v.items())
        if (e.is_string()) out.push_back(std::string(e.str()));
    return out;
}

bool contains(const std::vector<std::string>& v, const std::string& s) { return std::find(v.begin(), v.end(), s) != v.end(); }

const json::Value* rule_at(const json::Value& list, std::string_view path) {
    for (const auto& r : list.items())
        if (r.get("path") == path) return &r;
    return nullptr;
}

// The patterns `before` refused that nothing refuses any more (docs/design-refusals.md 8.4): the ones gone from the
// list, less one that a pattern still there, or one of `app`'s preset, covers (refusal_covered).
std::vector<std::string> refusals_removed(const json::Value& before, const json::Value& after, const std::string& app) {
    std::vector<std::string> now = strings_of(after["refuse"]), out;
    for (std::string& text : preset_patterns(app)) now.push_back(std::move(text));
    for (const std::string& gone : strings_of(before["refuse"]))
        if (!refusal_covered(now, gone)) out.push_back(gone);
    return out;
}

// What rules.only_endings lets through that it did not: per directory a list names before or after, the endings of
// the longest directory of the list over it, compared; none over it any more serves every kind of file there.
void endings_widened(const json::Value& before, const json::Value& after, std::vector<std::string>& out) {
    const auto over = [](const json::Value& list, std::string_view dir) {
        const json::Value* best = nullptr;
        for (const auto& o : list.items())
            if (dir.starts_with(o.get("path")) && (!best || o.get("path").size() > best->get("path").size())) best = &o;
        return best;
    };
    std::string every;
    for (const json::Value* list : {&before, &after})
        for (const auto& o : list->items()) {
            const std::string dir(o.get("path"));
            const json::Value *was = over(before, dir), *is = over(after, dir);
            if (!was || (list == &after && rule_at(before, dir))) continue;  // free to narrow; said once
            if (!is) {
                every += (every.empty() ? "" : ", ") + dir;
                continue;
            }
            const std::vector<std::string> had = strings_of((*was)["endings"]);
            std::string more;
            for (const std::string& e : strings_of((*is)["endings"]))
                if (!contains(had, e)) more += (more.empty() ? "" : ", ") + e;
            if (!more.empty()) out.push_back("serves " + more + " files below " + dir + ", which the site did not until now");
        }
    if (!every.empty()) out.push_back("serves every kind of file below " + every + ", where only some endings were until now");
}

// The site before and after, and the reasons found so far.
struct Change {
    const SiteSpec* before;  // null: a new site
    const SiteSpec& after;
    const Config& cfg;
    const SiteChangeFacts& facts;
    std::vector<std::string> out;

    void say(std::string line) {
        if (!contains(out, line)) out.push_back(std::move(line));
    }
};

void what_runs(Change& c) {
    if (!c.before) return;
    const SiteSpec &was = *c.before, &is = c.after;
    // A copy of the preset the site is on answers as the site did (docs/design-refusals.md 10): free. Of another, it is
    // another application's rules over these files.
    if (const std::string& copy = is.copied_from.preset; !copy.empty()) {
        if (copy != application(was))
            c.say("changes what the site runs: " + (was.copied_from.preset.empty() ? "app " + was.app : "a copy of the " + was.copied_from.preset + " preset") +
                  " becomes a copy of the " + copy + " preset");
        return;
    }
    if (is.app == was.app) return;
    std::string line = "changes what the site runs: app " + was.app + " becomes " + is.app;
    // From PHP to static (N1): no request-path refusal stands in for this decision, so the person approving reads what it
    // serves, in general: whatever the tree holds now or later (2026-11-06: an account of its contents missed a layout in
    // each report).
    if (is.app == "static" && php_app(was.app))
        line += ": static runs no PHP, so every PHP file under " + is.root + " is served to anyone as its source, with the passwords and keys in it, and so is every "
                "other file the " + was.app + " preset refuses there (its logs, backups, databases and the like)";
    else if (is.app == "static" && !preset_refused_paths(was.app).empty())
        // From an application server (the alpha.132 report, S2): its project directory is served whole.
        line += ": static serves every file under " + is.root + " to anyone (hidden ones aside): the project's code, its configuration and secrets, its "
                "databases and logs";
    c.say(std::move(line));
}

void where_its_files_are(Change& c) {
    const SiteSpec& is = c.after;
    if (!c.before) {
        // Over a root that is not empty (2026-11-06, the owner's decision, and the alpha.135 report, F1 and F3): one read of
        // the root decides and nothing is walked, so no layout of the tree keeps a file from the person approving, and the
        // reason names none; a new or empty root is free. An application's too (the alpha.176 report, F2): over what is there, a site
        // on a port the server gives out is one deleted a moment ago, made again without its address and password rules.
        if ((php_app(is.app) || is.app == "static" || service_app(is.app)) && c.facts.root != RootState::empty)
            c.say("the directory " + is.root + (c.facts.root == RootState::unreadable ? " exists and the server cannot read it" : " is not empty") + ", and once the site exists " +
                  (is.app == "static"      ? "everything it serves to anyone comes from there, PHP files as their source"
                   : service_app(is.app) ? "its application is what stands there"
                                         : "everything it serves or runs as PHP comes from there") +
                  ": look through it before you approve");
        return;
    }
    const SiteSpec& was = *c.before;
    if (is.root != was.root) {
        std::string line = "serves, or runs, files from another directory: " + is.root;
        // A static site's root moved (the alpha.132 report, F3b): what static serves there, whatever the new root holds
        // (2026-11-06, the alpha.135 report, F2), unless the app's line says it already (N1).
        if (is.app == "static" && !php_app(was.app)) line += ": everything a static site serves to anyone comes from there, PHP files as their source";
        c.say(std::move(line));
    }
    if (is.served_dir != was.served_dir) {
        // Both directories named whole, "" being the project directory itself (the alpha.133 report, S2).
        const auto served = [](const SiteSpec& s) { return s.served_dir.empty() ? "the project directory " + s.root + " itself" : s.root + "/" + s.served_dir; };
        c.say("serves, or runs, files from another directory of the project: " + served(is) + ", in place of " + served(was));
    }
    // The file tools ask for a code before they read the site's credential file, which its name tells or this field.
    if (!was.env_file.empty() && is.env_file != was.env_file && !files::secret_path(was.env_file, {}))
        c.say("stops keeping " + was.env_file + " as the site's credential file: the file tools read it without a code from then on");
}

// What the site runs as, and where the requests go that it does not answer itself.
void who_answers(Change& c) {
    const SiteSpec& is = c.after;
    const std::string upstream_was = c.before ? c.before->upstream : std::string(), php_was = c.before ? c.before->php_socket : std::string();
    if (const std::string& up = is.upstream; !up.empty() && up != upstream_was && !c.facts.port_assigned) {
        if (c.before) c.say("sends the site's visitors to another application: " + up + (upstream_off_host(up) ? ", off this host" : ""));
        else if (upstream_is_socket(up)) c.say("sends the site's visitors to the program behind a socket of this host: " + up);
        else if (upstream_off_host(up)) c.say("sends the site's visitors to an application off this host: " + up);
        else c.say("opens what listens at " + up + " to the site's visitors: a program of this host may count on nobody outside reaching it");
    }
    if (const std::string& php = is.php_socket; !php.empty() && php != php_was)
        c.say("sends the site's PHP requests, with all that visitors send, to the PHP service at " + php +
              (upstream_is_socket(php) || !upstream_off_host("tcp://" + php) ? "" : ", off this host"));
    if (!c.before) return;
    const auto account = [](const SiteSpec& s) {
        if (s.user.empty()) return std::string("none");
        return s.user + (s.group.empty() || s.group == s.user ? "" : ", group " + s.group);
    };
    if (account(is) != account(*c.before)) c.say("changes the account the site's PHP, scripts and tasks run as: " + account(*c.before) + " becomes " + account(is));
}

// Whether every client that `entry` admits was admitted by an entry of `had`, or by a range of `ranges`.
bool admitted(const std::string& entry, const std::vector<std::string>& had, const std::vector<Cidr>& ranges, const Config& cfg) {
    if (contains(had, entry)) return true;
    std::vector<Cidr> its;
    bool any = false;
    if (!access_entry(entry, cfg, its, any).empty() || any) return false;
    return std::all_of(its.begin(), its.end(), [&](const Cidr& r) { return std::any_of(ranges.begin(), ranges.end(), [&](const Cidr& o) { return r.within(o); }); });
}

// What the address rule deciding an address lets in that the one before did not; `where` is the address, or all below one.
void address_rule_widened(Change& c, const AccessRule& was, const AccessRule* is, const std::string& where, bool admin_left) {
    if (was.any || was.report) return;  // it refused nobody
    const bool admin = was.origin == "admin", itself = is && is->path == was.path && is->exact == was.exact;
    const std::string rule = admin ? "the admin rule" : "the address rule on " + was.path;
    if (!is) {
        const bool login = [&] {
            for (const AdminPath& p : preset_admin_paths(application(*c.before)))
                if (p.login && p.path == was.path) return true;
            return false;
        }();
        if (admin && login) c.say("opens the login page the admin rule covered");
        else if (admin && !admin_left) c.say("removes the admin rule: the administration pages open to every client");
        else if (admin) c.say("opens " + where + " to every client: the admin rule covered it");
        else if (where == was.path) c.say("removes the address rule on " + was.path + ": every client reaches it");
        else if (!contains(c.out, "removes the address rule on " + was.path + ": every client reaches it"))
            c.say("opens " + where + " to every client: the address rule on " + was.path + " covered it");
        return;
    }
    if (is->report)
        return c.say(itself ? "turns " + rule + " to report mode: nothing is refused" : "refuses nobody at " + where + " any more, where " + rule + " did: the rule on " + is->path + " only reports");
    if (is->any && !itself) return c.say("opens " + where + " to every client: " + rule + " covered it");
    for (const std::string& entry : is->allow_text)
        if (!admitted(entry, was.allow_text, was.allow, c.cfg))
            c.say(itself || (admin && is->origin == "admin") ? "widens " + rule + " to " + entry : "lets " + entry + " reach " + where + ", which " + rule + " kept from them");
}

void password_rule_widened(Change& c, const AuthRule& was, const AuthRule* is, const std::string& where) {
    if (was.open) return;
    const bool itself = is && is->path == was.path && is->exact == was.exact;
    if (!is) {
        if (where == was.path) c.say("removes the password on " + was.path);
        else if (!contains(c.out, "removes the password on " + was.path)) c.say("removes the password on " + where + ", which the rule on " + was.path + " asked for");
        return;
    }
    if (is->open) return c.say(itself ? "opens " + was.path + ": no password asked there any more" : "opens " + is->path + " inside the site's password rules");
    for (const std::string& entry : is->skip_text)
        if (!admitted(entry, was.skip_text, was.skip, c.cfg)) c.say("lets " + entry + " in without a password on " + is->path);
    if (is->plain_http && !was.plain_http) c.say("lets the password on " + is->path + " be sent over plain HTTP");
}

// The address and password rules, compared where the rule that decides an address may be another one: at each rule's own
// path and at an address below it, for the rules of both sites. Any other address is decided by the rules deciding one of
// these, so nothing is opened that is not seen here. Asked of the functions that judge a visitor's request.
void protections(Change& c) {
    if (!c.before) return;
    const SiteConfig was = protections_view(*c.before, c.cfg), is = protections_view(c.after, c.cfg);
    const bool admin_left = c.after.rules["admin"].is_object();
    const auto places = [](const auto& a, const auto& b) {
        std::vector<std::string> out;
        for (const auto* rules : {&a, &b})
            for (const auto& r : *rules)
                if (!contains(out, r.path)) out.push_back(r.path);
        std::sort(out.begin(), out.end());
        return out;
    };
    const auto below = [](const std::string& path) { return (path == "/" ? "" : path) + "/\x01"; };  // no rule is written for it: a path holds no control character
    for (const std::string& path : places(was.access, is.access)) {
        if (const AccessRule* r = access::rule_for(was, path)) address_rule_widened(c, *r, access::rule_for(is, path), path, admin_left);
        if (const AccessRule* r = access::rule_for(was, below(path))) address_rule_widened(c, *r, access::rule_for(is, below(path)), "what is below " + path, admin_left);
    }
    for (const std::string& path : places(was.auth, is.auth)) {
        if (const AuthRule* r = access::auth_rule_for(was, path)) password_rule_widened(c, *r, access::auth_rule_for(is, path), path);
        if (const AuthRule* r = access::auth_rule_for(was, below(path))) password_rule_widened(c, *r, access::auth_rule_for(is, below(path)), "what is below " + path);
    }
}

// The rules of the site but its address and password rules: which scripts run, what it refuses, which kinds of file.
void rules(Change& c) {
    if (!c.before) return;
    const json::Value &was = c.before->rules, &is = c.after.rules;
    // Taken away altogether is a change too: without entry points every .php of an app = "php" site runs. The first copy of
    // the preset the site is on writes the preset's own scripts down.
    const bool first_copy = c.before->copied_from.preset.empty() && !c.after.copied_from.preset.empty();
    // Named for the first time where every .php ran, whichever they are, fewer run than before (the alpha.176 report, R1). Not
    // where the site has locations of root's: one of them may have kept a script from running.
    const bool every_ran = !c.facts.unseen_locations && was["entry_points"].items().empty() && was["script_dirs"].items().empty() &&
                           preset_rules(c.before->app).value_or(PresetRules{}).every_php();
    const bool other_scripts = is["entry_points"].dump() != was["entry_points"].dump() || is["script_dirs"].dump() != was["script_dirs"].dump();
    if (!first_copy && ((other_scripts && !every_ran) || is["front_controller"].dump() != was["front_controller"].dump()))
        c.say("changes which PHP files of the site run (entry points, script directories, the front controller)");
    if (const std::vector<std::string> gone = refusals_removed(was, is, c.after.app); !gone.empty()) {
        constexpr std::size_t kNamed = 8;  // a whole server configuration translated may be a hundred
        std::string line = "answers paths the site refused until now: ";
        for (std::size_t i = 0; i < std::min(gone.size(), kNamed); ++i) line += (i ? ", " : "") + gone[i];
        if (gone.size() > kNamed) line += " and " + std::to_string(gone.size() - kNamed) + " more";
        c.say(std::move(line));
    }
    endings_widened(was["only_endings"], is["only_endings"], c.out);
}

// Rules this version does not read (a key another one wrote) hold protections no comparison sees.
void unread_rules(Change& c) {
    if (!c.before || !c.before->rules.is_object() || c.before->rules.dump() == c.after.rules.dump()) return;
    json::Value read;
    if (const std::string why = check_rules(c.before->rules, *c.before, read); !why.empty())
        c.say("replaces rules this version of agensio does not read (" + why + "): what they refused or protected is not compared with the new ones");
}

// How the site is reached: HTTPS, the proxies it believes, its addresses, encoded slashes. A new site opens nothing here.
void how_it_is_reached(Change& c) {
    if (!c.before) return;
    const SiteSpec &was = *c.before, &is = c.after;
    if (was.https != "none") {
        if (is.https == "none") c.say("turns HTTPS off: what visitors send and are sent, passwords among it, crosses the network readable by anybody on the way");
        else if (was.redirect_http && !is.redirect_http) c.say("serves the site over plain HTTP too, where visitors were sent to HTTPS: what they send that way is readable by anybody on the way");
    }
    if (is.encoded_slashes == "allow" && was.encoded_slashes != "allow") c.say("answers addresses with an encoded slash in them (%2F, %5C), which the site refused until now");
    if (was.own_trusted_proxies) {
        std::vector<Cidr> had, now;
        for (const std::string& e : was.trusted_proxies) (void)site_trusted_entry(e, c.cfg, had);
        if (is.own_trusted_proxies)
            for (const std::string& e : is.trusted_proxies) (void)site_trusted_entry(e, c.cfg, now);
        else now = c.cfg.trusted_proxies;
        std::string more;
        for (const Cidr& r : now)
            if (std::none_of(had.begin(), had.end(), [&](const Cidr& o) { return r.within(o); })) more += (more.empty() ? "" : ", ") + r.text();
        if (!more.empty()) c.say("believes what " + more + " says of who a visitor is: the site's address rules, and its logs, go by it");
    }
    // A site on an address of this host alone, or of a network inside, that takes another one: visitors come who did not.
    const auto addresses = [&](const SiteSpec& s) {
        std::vector<std::string> plain;
        bool by_default = false;
        std::vector<std::string> all = spec_listen(s, c.cfg, plain, by_default);
        all.insert(all.end(), plain.begin(), plain.end());
        return all;
    };
    const auto everywhere = [](const std::string& a) { return a.starts_with("0.0.0.0:") || a.starts_with("[::]:"); };
    const std::vector<std::string> had = addresses(was);
    if (std::none_of(had.begin(), had.end(), everywhere))
        for (const std::string& a : addresses(is))
            if (!contains(had, a)) c.say("answers on " + a + ", where the site did not until now");
}

// Records kept out of the logs, or deleted sooner (docs/configuration.md 8b): the paths a change adds or widens, the days
// it sets or lowers; removing a path or raising the days is free.
void records(Change& c) {
    const std::vector<std::string> had = c.before ? c.before->access_log_exclude_paths : std::vector<std::string>{};
    for (const std::string& p : c.after.access_log_exclude_paths)
        if (std::none_of(had.begin(), had.end(), [&](const std::string& w) { return log_exclude::covers(w, p); }))  // not within one it had
            c.say("keeps requests under " + p + " out of the site's access log, and their client address out of the error log: what happens there leaves no record");
    const int days = c.after.access_log_keep_days, was = c.before ? c.before->access_log_keep_days : 0;
    if (days >= 1 && (was == 0 || days < was))
        c.say("deletes the site's rotated access-log lines older than " + std::to_string(days) + (days == 1 ? " day" : " days") + " (" +
              (was ? std::to_string(was) + " until now" : std::string("logrotate's 14 until now")) + "): nothing brings them back");
}

// Rewrite rules (docs/design-rewrite.md 8, decision 5): every change, as a changed front controller, since it decides which
// file or script answers an address, and unlike a redirect the visitor sees no sign of it. A list that means what the site
// has now, in other words or another order of its keys, is none.
void rewrite_rules(Change& c) {
    static const json::Value none;
    const json::Value &was = c.before ? c.before->rewrites : none, &is = c.after.rewrites;
    if ((was.items().empty() && is.items().empty()) || was.dump() == is.dump()) return;
    if (const std::string shown = is.items().empty() ? "" : rewrites_as_shown(is); !shown.empty() && shown == rewrites_as_shown(was)) return;
    c.say("changes which file or script answers the site's addresses (its rewrite rules): the visitor keeps the address asked for and sees no sign of it");
}

// Where the site sends its visitors: elsewhere is asked about, and to its own domain when it takes a name outside that, or
// has one and starts to redirect: the visitors of a name another site gave up would end here (2026-12-23).
void where_it_sends(Change& c) {
    static const json::Value none;
    const std::string& domain = c.after.domain;
    std::vector<std::string> names_had, outside;
    if (c.before)
        for (const std::string& a : c.before->aliases) names_had.push_back(lower(a));
    for (const std::string& a : c.after.aliases)
        if (!own_host(domain, lower(a))) outside.push_back(lower(a));
    const auto judge = [&](const std::string& host, bool had, const std::string& elsewhere) {
        if (!had && !own_host(domain, host)) return c.say(elsewhere);
        std::string names;
        for (const std::string& a : outside)
            if (a != host && !(had && contains(names_had, a))) names += (names.empty() ? "" : ", ") + a;
        if (!names.empty()) c.say("sends the visitors of " + names + ", outside the site's domain " + domain + ", to " + host);
    };
    const json::Value& rules_had = c.before ? c.before->redirects : none;
    for (const auto& rule : c.after.redirects.items()) {
        const std::string to(rule.get("to"));
        const std::string host = url_host(to);
        if (host.empty()) continue;  // a path: the visitor stays on the name asked for
        bool had = false;  // the same rule, and not an exact path become everything below it
        for (const auto& old : rules_had.items())
            had = had || (old.get("from") == rule.get("from") && old.get("to") == to && (old.get("match") != "exact" || rule.get("match") == "exact"));
        judge(host, had, "redirects " + std::string(rule.get("from")) + " to another host: " + to);
    }
    // canonical sends every other name of the site to that one (docs/redirects.md 3).
    if (const std::string to = lower(c.after.canonical); !to.empty())
        judge(to, c.before && to == lower(c.before->canonical), "redirects the visitors of the site's other names to another host: canonical " + to);
}

}  // namespace

std::vector<std::string> site_approval_reasons(const SiteSpec* before, const SiteSpec& after, const Config& cfg, const SiteChangeFacts& facts) {
    Change c{before, after, cfg, facts, {}};
    for (const auto judge : {what_runs, where_its_files_are, rules, protections, unread_rules, who_answers, how_it_is_reached, records, rewrite_rules, where_it_sends}) judge(c);
    // One line each, wherever shown: a reason carries names from the request.
    for (std::string& line : c.out) line = escape_line(line);
    return c.out;
}

}  // namespace agensio::control
