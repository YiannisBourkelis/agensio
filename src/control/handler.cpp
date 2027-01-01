#include "control/handler.hpp"

#include <ctime>

#include <chrono>
#include <cstdio>

#include <algorithm>
#include <array>
#include <cerrno>
#include <vector>
#include <memory>
#include <optional>
#include <utility>
#include <cstring>
#include <filesystem>
#include <fstream>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "control/binaries.hpp"
#include "control/commands.hpp"
#include "control/preset_copy.hpp"
#include "control/protection.hpp"
#include "control/reference.hpp"
#include "control/settings.hpp"
#include "control/site_approval.hpp"
#include "control/site_files.hpp"
#include "control/sites.hpp"
#include "core/body.hpp"
#include "core/site_fields.hpp"
#include "core/site_notices.hpp"
#include "services/appenv.hpp"
#ifdef AGENSIO_HAS_AUTH
#include "services/authusers.hpp"
#endif
#include "services/archive.hpp"
#include "services/files.hpp"
#include "services/install.hpp"
#include "services/pools.hpp"
#include "services/provision.hpp"
#include "services/root_commands.hpp"
#include "services/sitebinary.hpp"
#include "services/tasks.hpp"
#include "services/totp.hpp"

namespace agensio {

void ControlHandler::reply(Stream& s, int status, const json::Value& body) {
    // AnswerAs's status is the first reply's under it, the command's own: a request the connection
    // reads next, pipelined and answered inline from the same completion, answers as itself.
    const int as = std::exchange(answer_as_, 0);
    if (as != 0) status = as;
    // A dry run of a change the gate holds back says so in its answer (docs/design-site-operations.md 27.2),
    // a dry run that would go ahead only: one refused, or with root's steps first (ok: false), is refused
    // for real too and waits for no one (the alpha.127 report: a refusal told the agent to have it approved).
    if (const auto it = notes_.find(&s); it != notes_.end()) {
        json::Value merged = body;
        const bool goes_ahead = status / 100 == 2 && !(body["ok"].type() == json::Value::Type::boolean && !body["ok"].boolean());
        if (merged.is_object() && goes_ahead)
            merged.set("needs_approval", it->second)
                .set("approval_note", "done for real, this change waits for a person's approval with a code from their authenticator app (agensio ctl approve)");
        notes_.erase(it);
        emit(s, status, merged, as == 503);
        return;
    }
    emit(s, status, body, as == 503);
}

void ControlHandler::emit(Stream& s, int status, const json::Value& body, bool retry_after) {
    Response& r = s.response;
    r.status = status;
    r.buffer = body.dump();
    r.buffer.push_back('\n');
    r.scratch = "Content-Type: application/json\r\nCache-Control: no-store\r\nX-Agensio-Version: " AGENSIO_VERSION "\r\n";
    if (retry_after) r.scratch += "Retry-After: 1\r\n";
    r.scratch += "Content-Length: " + std::to_string(r.buffer.size()) + "\r\n\r\n";
    r.prebuilt_headers = r.scratch;
    r.prebuilt_terminated = true;
    r.head = s.request.method == Method::head;
    r.body = MemoryBody{std::string_view(r.buffer)};
}

bool ControlHandler::require(Stream& s, Role needed, std::string_view command) {
    const Role role = static_cast<Role>(s.conn.role);
    if (role >= needed) return true;
    audit(s.conn.peer_uid, s.conn.peer_gid, role, command, "forbidden");
    reply(s, 403, json::Value::object().set("error", "forbidden").set("role", std::string(role_name(role)))
                      .set("needs", std::string(role_name(needed))));
    return false;
}

void ControlHandler::audit(long uid, long gid, Role role, std::string_view what, std::string_view result) {
    if (!logs_ || audit_ < 0) return;
    std::tm tm{};
    const std::time_t now = std::time(nullptr);
    ::localtime_r(&now, &tm);
    char stamp[32];
    const std::size_t n = std::strftime(stamp, sizeof stamp, "%Y/%m/%d %H:%M:%S", &tm);
    std::string line(stamp, n);
    // What the caller gave (a reason, a site's name, a task's argument) written as escape_line writes it: one
    // line whatever it holds, so no caller's text can end its line and add lines of its own making, which a
    // reader of the audit could not tell from the server's (the memory-safety review of 2026-11-19, N8).
    line += " uid=" + std::to_string(uid) + " gid=" + std::to_string(gid) + " role=" + std::string(role_name(role)) +
            " " + control::escape_line(what) + ": " + control::escape_line(result) + "\n";
    logs_->sink(audit_).write(line);
}

namespace {
constexpr std::size_t kBodyMax = 256 * 1024;

// Defined further down, used by the request intake and the gate above them.
const SiteConfig* env_site(const Config& cfg, std::string_view name, int& status, json::Value& refusal);

struct BodyRead {
    std::string data;
    std::string path;  // the request's path, kept from before the first read (ControlHandler::start)
    char chunk[8192];
};
}  // namespace

void ControlHandler::start(Stream& s, WorkerState& ws, std::function<void()> done) {
    if (s.request.method == Method::put) {
        const std::string_view path = ws.path;
        if (path.starts_with("/v1/uploads/") && path.size() > 12) {
            upload_receive(s, path.substr(12), std::move(done));
        } else {
            s.response.headers.add("Allow", "GET, HEAD, POST");
            reply(s, path.starts_with("/v1/uploads/") ? 400 : 405,
                  json::Value::object().set("error", path.starts_with("/v1/uploads/") ? "PUT /v1/uploads/NAME needs a file name" : "method not allowed"));
            done();
        }
        return;
    }
    if (!s.request.has_body || !s.request.body) {
        s.response.buffer.clear();
        if (!handle_deferred(s, ws, ws.path, done)) done();
        return;
    }
    auto state = std::make_shared<BodyRead>();
    // The path is the request's own from here. Until 0.1.0-alpha.151 the command was chosen, once the
    // body had been read, by the worker's scratch: the path of whichever request worker 0 routed
    // meanwhile, a public one or another control connection's, so a POST whose body came after its
    // head ran, with its caller's role and its body, as a command for that other path (the
    // memory-safety review's N2).
    state->path = ws.path;
    auto step = std::make_shared<std::function<void()>>();
    // The step refers to itself weakly: the read in flight (its completion below) is what
    // keeps the chain alive, so the chain ends with the last read. Capturing the step
    // strongly made a cycle that outlived the request, and with it the connection and its
    // buffers, once per request with a body (LeakSanitizer, 2026-09-24).
    *step = [this, &s, &ws, state, weak = std::weak_ptr<std::function<void()>>(step), done]() {
        std::shared_ptr<std::function<void()>> step = weak.lock();
        if (!step) return;
        s.request.body->async_read(state->chunk, sizeof state->chunk, [this, &s, &ws, state, step, done](std::error_code ec, std::size_t n) {
            if (ec) return;  // the connection handles a vanished client
            if (n == 0) {
                s.response.buffer = std::move(state->data);
                std::function<void()> d = done;
                if (!handle_deferred(s, ws, state->path, d)) d();
                return;
            }
            state->data.append(state->chunk, n);
            if (state->data.size() > kBodyMax) {
                reply(s, 413, json::Value::object().set("error", "body too large"));
                done();
                return;
            }
            (*step)();
        });
    };
    (*step)();
}

void ControlHandler::audit_peer(const Stream& s, std::string_view what, std::string_view result) {
    audit(s.conn.peer_uid, s.conn.peer_gid, static_cast<Role>(s.conn.role), what, result);
}

void ControlHandler::handle(Stream& s, WorkerState& ws) {
    std::function<void()> none;
    handle_deferred(s, ws, ws.path, none);
}

bool ControlHandler::handle_deferred(Stream& s, WorkerState& ws, std::string_view path, std::function<void()>& done) {
    const Request& req = s.request;
    notes_.erase(&s);  // a note belongs to the request that made it, never to a later one on the connection
    if (s.conn.peer_uid == 0 && s.request.headers.get("x-agensio-client").starts_with("mcp")) bridge_root_seen_ = std::time(nullptr);
    if (req.method == Method::post) return mutate(s, ws, path, done);
    // The read commands (F2): every one is a GET, every one needs the viewer role.
    const bool read_command = path == "/v1/status" || path == "/v1/sites" || path.starts_with("/v1/sites/") ||
                              path == "/v1/config/validate" || path == "/v1/logs" || path == "/v1/health" ||
                              path == "/v1/presets" || path == "/v1/uploads" || path == "/v1/settings" || path == "/v1/config/reference" ||
                              path == "/v1/trash" || path == "/v1/protection" || path == "/v1/php" || path == "/v1/approvals" ||
                              path.starts_with("/v1/approvals/");
    if (!read_command) {
        reply(s, 404, json::Value::object().set("error", "unknown command").set("path", std::string(path)));
        return false;
    }
    if (req.method != Method::get && req.method != Method::head) {
        s.response.headers.add("Allow", "GET, HEAD");
        reply(s, 405, json::Value::object().set("error", "method not allowed"));
        return false;
    }
    if (!require(s, Role::viewer, path.substr(4))) return false;
    if (!backend_) {
        reply(s, 503, json::Value::object().set("error", "no backend"));
        return false;
    }
    if (path == "/v1/approvals" || path.starts_with("/v1/approvals/")) {
        // What waits for approval shows the changes themselves (a file's text, a site file's diff): admin.
        if (!require(s, Role::admin, path.substr(4))) return false;
        approvals_get(s, path == "/v1/approvals" ? std::string_view() : path.substr(14));
        return false;
    }
    if (path.starts_with("/v1/sites/") && (path.ends_with("/files") || path.ends_with("/history")) && path.size() > 16) {
        // A site's files are its owner's: admin, listing and reading included (design section 10, decision 7).
        if (!require(s, Role::admin, path.substr(4))) return false;
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "files need an asynchronous caller"));
            return false;
        }
        const bool hist = path.ends_with("/history");
        const std::string name(path.substr(10, path.size() - 10 - (hist ? 8 : 6)));
        json::Value args = json::Value::object();
        const bool read = !control::query_value(req.target, "read").empty() && control::query_value(req.target, "read") != "0";
        args.set("op", hist ? "history" : read ? "read" : "list").set("path", control::query_value(req.target, "path"));
        for (const char* n : {"offset", "tail"})
            if (const std::string v = control::query_value(req.target, n); !v.empty()) args.set(n, static_cast<double>(std::strtoull(v.c_str(), nullptr, 10)));
        if (control::query_value(req.target, "base64") == "1" || control::query_value(req.target, "base64") == "true") args.set("base64", true);
        // A credential or database file's read waits for approval, as a change does (design 27.2).
        if (read && secret_file(name, args.get("path"))) {
            json::Value body = args;
            body.set("confirm", true).set("reason", "read " + std::string(args.get("path")));
            control::ApprovalContext actx;
            actx.secret_read = true;
            std::vector<std::string> why = control::approval_reasons("/v1/sites/" + name + "/file", "file", body, actx);
            return queue_for_approval(s, ws, "/v1/sites/" + name + "/file", "file", body, body.get("reason"), std::move(why), done);
        }
        site_files(s, name, args, "sites/" + name + (hist ? "/history" : "/files"), done);
        return true;
    }
    if (path.starts_with("/v1/sites/") && path.ends_with("/env") && path.size() > 14) {
        // A site's environment holds its secrets: admin only, every read audited.
        if (!require(s, Role::admin, path.substr(4))) return false;
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "env needs an asynchronous caller"));
            return false;
        }
        const std::string name(path.substr(10, path.size() - 10 - 4));
        // A value revealed leaves the server for whoever asked: the reveal waits for approval, as a
        // credential file's read does (design 27.2); names, lengths and fingerprints come at once.
        if (const std::string asked = control::query_value(req.target, "reveal"); !asked.empty()) {
            json::Value reveal = json::Value::array();
            for (std::size_t pos = 0; pos < asked.size();) {
                std::size_t comma = asked.find(',', pos);
                if (comma == std::string::npos) comma = asked.size();
                const std::string n = asked.substr(pos, comma - pos);
                pos = comma + 1;
                if (n.empty()) continue;
                if (n.size() > 64 || n.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos) {
                    reply(s, 400, json::Value::object().set("error", "reveal names variables: ?reveal=NAME,NAME"));
                    return false;
                }
                reveal.push(n);
            }
            int status = 0;
            json::Value refusal;
            if (!env_site(backend_->running(), name, status, refusal)) {
                reply(s, status, refusal);
                return false;
            }
            json::Value body = json::Value::object().set("reveal", reveal).set("confirm", true).set("reason", "reveal " + asked);
            std::vector<std::string> why = control::approval_reasons("/v1/sites/" + name + "/env", "env", body);
            return queue_for_approval(s, ws, "/v1/sites/" + name + "/env", "env", body, body.get("reason"), std::move(why), done);
        }
        site_env_show(s, name, done);
        return true;
    }
    if (path.starts_with("/v1/sites/") && path.ends_with("/auth-users") && path.size() > 21) {
        // A site's password users: who may log in where is an administrator's to see; audited.
        if (!require(s, Role::admin, path.substr(4))) return false;
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "auth-users needs an asynchronous caller"));
            return false;
        }
        site_auth_users(s, path.substr(10, path.size() - 10 - 11), done);
        return true;
    }
    if (path.starts_with("/v1/sites/") && (path.ends_with("/service") || path.ends_with("/service/logs"))) {
        // The application's own journal can carry what it printed of its secrets: admin, audited.
        const bool logs = path.ends_with("/service/logs");
        if (logs && !require(s, Role::admin, path.substr(4))) return false;
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "service needs an asynchronous caller"));
            return false;
        }
        const std::size_t suffix = logs ? 13 : 8;
        if (path.size() <= 10 + suffix) {
            reply(s, 404, json::Value::object().set("error", "no such site"));
            return false;
        }
        site_service(s, path.substr(10, path.size() - 10 - suffix), logs, done);
        return true;
    }
    if (path == "/v1/protection") {
        // Host protection: viewer, since it reveals the ports, log paths and login paths that
        // status, site_show and the reference reveal already, and nothing root alone knows.
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "protection needs an asynchronous caller"));
            return false;
        }
        protection_show(s, done);
        return true;
    }
    if (path == "/v1/php") {
        // The PHP versions installed and installable (docs/configuration.md 7b): viewer, read-only;
        // their programs run off the workers, through the helper as root when there is one.
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "php needs an asynchronous caller"));
            return false;
        }
        backend_->php_versions_async([this, &s, done](json::Value v) {
            reply(s, 200, v);
            done();
        });
        return true;
    }
    if (path == "/v1/trash") {
        // What a deleted site left: its pieces' sizes and origins, the account it had. Admin: a
        // site's directory names are a tenant's, and a restore needs the same role.
        if (!require(s, Role::admin, path.substr(4))) return false;
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "trash needs an asynchronous caller"));
            return false;
        }
        trash_list(s, done);
        return true;
    }
    if (path == "/v1/status") {
        json::Value body = backend_->status();
        body.set("peer", json::Value::object()
                             .set("uid", static_cast<double>(s.conn.peer_uid))
                             .set("gid", static_cast<double>(s.conn.peer_gid))
                             .set("role", std::string(role_name(static_cast<Role>(s.conn.role)))));
        reply(s, 200, body);
    } else if (path == "/v1/sites") {
        reply(s, 200, backend_->sites());
    } else if (path == "/v1/settings") {
        reply(s, 200, control::settings_catalog(backend_->running(), nullptr));
    } else if (path == "/v1/config/reference") {
        json::Value v = !control::query_value(req.target, "names").empty()
                            ? control::config_reference_names()
                            : control::config_reference(&backend_->running(), control::query_value(req.target, "key"), control::query_value(req.target, "table"));
        const int status = v["error"].is_null() ? 200 : 404;
        reply(s, status, std::move(v));
    } else if (path.starts_with("/v1/sites/") && path.ends_with("/access") && path.size() > 17) {
        // Access by client address (docs/configuration.md 19): what the site's rules decide for
        // one path and one address, before a rule is enforced or when a user is refused.
        const std::string_view name = path.substr(10, path.size() - 10 - 7);
        const Config& cfg = backend_->running();
        const SiteConfig* site = control::find_site(cfg, name);
        if (!site) {
            reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
            return false;
        }
        std::string error;
        json::Value v = control::access_check(cfg, *site, control::query_value(req.target, "path"), control::query_value(req.target, "address"), error);
        if (!error.empty()) reply(s, 400, json::Value::object().set("error", error));
        else reply(s, 200, v);
    } else if (path.starts_with("/v1/sites/") && path.ends_with("/path") && path.size() > 15) {
        // What the site does with one GET for a path and why (docs/configuration.md 6b): the
        // check an agent runs after translating an application's server rules.
        const std::string_view name = path.substr(10, path.size() - 10 - 5);
        const Config& cfg = backend_->running();
        const SiteConfig* site = control::find_site(cfg, name);
        if (!site) {
            reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
            return false;
        }
        std::string error;
        // Proposed path redirects (docs/redirects.md 8, alpha.83): the answer as if they replaced the
        // site's own, checked as the loader would; nothing changes.
        // Proposed [[site.response_headers]] likewise (docs/headers.md 7, alpha.92), alone or with them.
        // Proposed [[site.rewrite]] rules likewise (docs/design-rewrite.md 8), compiled and judged with the
        // site's other rules and locations, after any proposed redirects (a redirect rule answers first).
        const std::string proposed = control::query_value(req.target, "redirects");
        const std::string proposed_headers = control::query_value(req.target, "response_headers");
        const std::string proposed_rewrites = control::query_value(req.target, "rewrites");
        SiteConfig preview;
        const bool previewing = !proposed.empty() || !proposed_headers.empty() || !proposed_rewrites.empty();
        if (previewing) preview = *site;
        auto load = [&](const std::string& text, const char* what, auto&& loader) {
            json::Value rules;
            std::string perr;
            if (!json::parse(text, rules, perr)) {
                reply(s, 400, json::Value::object().set("error", std::string(what) + " is not JSON: " + perr));
                return false;
            }
            if (const std::string why = loader(rules, preview); !why.empty()) {
                reply(s, 400, json::Value::object().set("error", why));
                return false;
            }
            return true;
        };
        if (!proposed.empty() && !load(proposed, "redirects", [](const json::Value& r, SiteConfig& p) { return load_redirect_rules(r, p); })) return false;
        if (!proposed_headers.empty() &&
            !load(proposed_headers, "response_headers", [&cfg](const json::Value& r, SiteConfig& p) {
                // A managed site's rules.cache renders rules of its own (control::cache_header_rules): kept beside the proposed ones.
                control::SiteSpec spec;
                if (!r.is_array() || !control::read_managed(control::site_file(cfg, p.server_names.front()), spec)) return load_response_header_rules(r, p);
                json::Value all = r;
                const json::Value cached = control::cache_header_rules(spec);  // named: a temporary would end before the loop
                for (const auto& c : cached.items()) all.push(c);
                return load_response_header_rules(all, p);
            }))
            return false;
        if (!proposed_rewrites.empty() &&
            !load(proposed_rewrites, "rewrites", [&cfg](const json::Value& r, SiteConfig& p) { return load_rewrite_rules(r, p, cfg.max_header_size, true); }))
            return false;
        json::Value v = control::path_check(cfg, previewing ? preview : *site, control::query_value(req.target, "path"), error);
        if (previewing && error.empty()) {
            v.set("preview", true);
            if (!preview.redirect_notes.empty()) v.set("redirect_notes", control::redirect_notes_json(preview));
            if (!preview.header_notes.empty()) v.set("response_header_notes", control::header_notes_json(preview));
            if (!preview.rewrite_notes.empty()) v.set("rewrite_notes", control::rewrite_notes_json(preview));
        }
        if (!error.empty()) reply(s, 400, json::Value::object().set("error", error));
        else reply(s, 200, v);
    } else if (path.starts_with("/v1/sites/") && path.ends_with("/tasks")) {
        // The named tasks a site's preset offers (F13): from the table, nothing else can run.
        const std::string_view name = path.substr(10, path.size() - 10 - 6);
        const Config& cfg = backend_->running();
        const SiteConfig* site = control::find_site(cfg, name);
        if (!site) {
            reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
            return false;
        }
        const std::string app = site->app.empty() ? "static" : site->app;
        tasks::CatalogContext cc;
        cc.timeout_cap = cfg.control.task_timeout;
        cc.runtime_dir = [&cfg](std::string_view runtime) { return runtime_dir(cfg.control, runtime); };
        cc.sites_root = cfg.control.sites_root.empty() ? std::string("/var/www") : cfg.control.sites_root;
        std::string directory = site->project_root.empty() ? site->root : site->project_root;
        std::string link_note;  // Laravel's rows find no artisan because the way passed a symbolic link
        if (const tasks::Row* php_row = tasks::find(app, "optimize")) {  // the site's PHP binary and artisan's directory, for Laravel's rows
            const control::TaskSetup ts = control::task_setup(cfg, *site, *php_row);
            cc.php_program = ts.program;
            cc.php_problem = ts.error;
            cc.php_run_as_root = ts.run_as_root;
            directory = ts.dir;
            std::error_code ec;
            if (!ts.link.empty() && std::filesystem::symlink_status(std::filesystem::path(ts.dir) / "artisan", ec).type() != std::filesystem::file_type::regular)
                link_note = "no artisan file in " + ts.dir + ": " + control::linked_release_note(ts);
        }
        json::Value list = tasks::catalog(app, &cc);
        // Every package a task's interpreter is missing, once: root installs them before the
        // first task instead of on the third (2026-09-27 report).
        json::Value missing = json::Value::array();
        for (const auto& t : list.items()) {
            const std::string_view cmd = t["interpreter"].get("run_as_root");
            bool seen = cmd.empty();
            for (const auto& m : missing.items()) seen = seen || m.str() == cmd;
            if (!seen) missing.push(std::string(cmd));
        }
        json::Value body = json::Value::object().set("site", std::string(name)).set("app", app).set("tasks", std::move(list));
        if (!missing.items().empty()) body.set("run_as_root", std::move(missing));
        if (tasks::has_tasks(app)) {
            const auto it = running_tasks_.find(site->server_names.front());
            body.set("running", it == running_tasks_.end() ? json::Value(nullptr) : json::Value(it->second))
                .set("downloads", cfg.control.task_downloads).set("timeout_cap", static_cast<double>(cfg.control.task_timeout))
                .set("runs_as", site->user.empty() ? json::Value(nullptr) : json::Value(site->user))
                .set("directory", directory);
            if (site->user.empty()) body.set("refused", control::needs_account_error("a site's task"));  // every task (0.1.0-alpha.156)
            if (!link_note.empty()) body.set("note", link_note);
            if (node_app(app)) body.set("entry", site->entry.empty() ? json::Value(nullptr) : json::Value(site->entry));
            if (python_app(app))
                body.set("project", site->project)
                    .set("virtualenv", (cfg.state_dir.empty() ? std::string("<state_dir>") : cfg.state_dir) + "/" +
                                           (site->user.empty() ? std::string("<the site's account>") : site->user) + "/venvs/" + site->server_names.front());
        } else {
            body.set("hint", "tasks belong to a preset: app = \"rails\", \"redmine\", \"django\" and \"wagtail\" have them. This site's app has none, "
                             "and agensio runs no other command.");
        }
        reply(s, 200, body);
    } else if (path.starts_with("/v1/sites/") && path.ends_with("/task-output")) {
        // The last task's output in slices (admin, as the task itself).
        if (!require(s, Role::admin, path.substr(4))) return false;
        const std::string_view name = path.substr(10, path.size() - 10 - 12);
        const SiteConfig* site = control::find_site(backend_->running(), name);
        const auto it = site ? last_output_.find(site->server_names.front()) : last_output_.end();
        if (!site || it == last_output_.end()) {
            // A scheduled run keeps its record apart, so the deploy's output stays here: say where it is (the
            // alpha.125 report).
            json::Value answer = json::Value::object().set("error", site ? "no task output kept for this site since the server started" : "no such site").set("site", std::string(name));
            if (site && schedule_app(site->app))
                answer.set("hint", "the scheduler's own runs are not kept here: site_service_status shows the last one (runs, last_output_end) and site_service_logs each one");
            reply(s, 404, answer);
            return false;
        }
        const TaskOutput& o = it->second;
        const std::size_t offset = std::min<std::size_t>(o.text.size(), static_cast<std::size_t>(std::strtoull(control::query_value(req.target, "offset").c_str(), nullptr, 10)));
        std::size_t length = static_cast<std::size_t>(std::strtoull(control::query_value(req.target, "length").c_str(), nullptr, 10));
        if (length == 0 || length > 65536) length = 65536;
        std::size_t end = std::min(o.text.size(), offset + length);
        // A slice ends on a character boundary, so each answer is valid UTF-8 and next_offset
        // starts the next one on a boundary too.
        while (end > offset && end < o.text.size() && (static_cast<unsigned char>(o.text[end]) & 0xc0) == 0x80) --end;
        if (end == offset) end = std::min(o.text.size(), offset + length);
        reply(s, 200, json::Value::object().set("site", it->first).set("task", o.task).set("at", o.at).set("output_bytes", o.total)
                          .set("kept", static_cast<double>(o.text.size())).set("kept_all", !o.cut).set("offset", static_cast<double>(offset))
                          .set("next_offset", end < o.text.size() ? json::Value(static_cast<double>(end)) : json::Value(nullptr))
                          .set("output", o.text.substr(offset, end - offset)));
    } else if (path.starts_with("/v1/sites/") && path.ends_with("/unit")) {
        // The Puma unit of a Rails site, for root to put in place (read-only text; F14 will apply it).
        const std::string_view name = path.substr(10, path.size() - 10 - 5);
        const SiteConfig* site = control::find_site(backend_->running(), name);
        if (!site) reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
        else {
            json::Value u = control::service_unit(*site, backend_->running());
            if (const std::string why = u["ok"].boolean() ? control::unit_refusal(backend_->running(), *site) : std::string(); !why.empty())
                u = json::Value::object().set("ok", false).set("site", site->server_names.front()).set("error", why);
            reply(s, u["ok"].boolean() ? 200 : 409, u);
        }
    } else if (path.starts_with("/v1/sites/") && path.ends_with("/settings")) {
        const std::string_view name = path.substr(10, path.size() - 10 - 9);
        const SiteConfig* site = control::find_site(backend_->running(), name);
        if (site) reply(s, 200, control::settings_catalog(backend_->running(), site));
        else reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
    } else if (path.starts_with("/v1/sites/")) {
        bool found = false;
        json::Value body = backend_->site(path.substr(10), found);
        if (found) {
            // A managed site's rules (control/sites.hpp), as data: the locations they render
            // are in the listing, this says which ones the rules made.
            control::SiteSpec spec;
            const Config& running = backend_->running();
            if (const SiteConfig* site = control::find_site(running, path.substr(10));
                site && control::read_managed(control::site_file(running, site->server_names.front()), spec)) {
                if (spec.rules.is_object() && !spec.rules.members().empty()) body.set("rules", spec.rules);
                // Root additions (design section 20): the root-owned file beside the managed one
                // where root extends the site with locations no field covers; named before it
                // exists too, so an agent knows where the block it hands root belongs.
                const std::string& domain = site->server_names.front();
                const std::filesystem::path file = control::site_file(running, domain).parent_path() / (domain + std::string(kRootAdditionsSuffix));
                json::Value paths = json::Value::array();
                for (const auto& l : site->locations)
                    if (l.origin.starts_with("root:")) paths.push(l.path + (l.exact ? " (exact)" : l.suffix ? " (suffix)" : ""));
                json::Value ra = json::Value::object()
                                     .set("file", file.string())
                                     .set("present", !site->root_additions.empty())
                                     .set("locations", static_cast<double>(paths.items().size()))
                                     .set("paths", std::move(paths));
                if (!site->root_additions.empty()) {
                    json::Value files = json::Value::array();
                    for (const auto& f : site->root_additions) files.push(f);
                    ra.set("files", std::move(files));
                }
                ra.set("note", "root's file (0644), never written by the control plane: `site = \"" + domain +
                                   "\"` on its first line, then [[location]] tables with any key config_reference lists for [[site.location]]; "
                                   "agensio reload applies it and the site stays managed; a location at a path the site file already has is refused at reload");
                body.set("root_additions", std::move(ra));
            }
            reply(s, 200, body);
        } else {
            reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(path.substr(10))));
        }
    } else if (path == "/v1/config/validate") {
        reply(s, 200, backend_->validate());
    } else if (path == "/v1/logs") {
        // A site that does not exist is a 404, as for the other site commands: a mistyped name
        // answered "count 0" read as "no errors" (2026-10-02 alpha.43 report).
        int status_min = 500;
        if (const std::string site = control::query_value(req.target, "site"); !site.empty() && !control::find_site(backend_->running(), site))
            reply(s, 404, json::Value::object().set("error", "no such site").set("site", site));
        else if (const std::string status = control::query_value(req.target, "status"); !control::status_filter(status, status_min))
            // Never guessed at: a filter misread shows the wrong lines as if they were the answer.
            reply(s, 400, json::Value::object()
                              .set("error", "status must be 5xx (the default), another class such as 4xx (that class and above), all, or a status such as 404 (that status and above)")
                              .set("status", status));
        else if (!done)
            reply(s, 200, backend_->logs(req.target));
        else {
            // On a thread: a window across the rotation reads the rotated files (the alpha.101 report).
            backend_->logs_async(std::string(req.target), [this, &s, done](json::Value v) {
                reply(s, 200, v);
                done();
            });
            return true;
        }
    } else if (path == "/v1/presets") {
        reply(s, 200, preset_catalog());
    } else if (path == "/v1/uploads") {
        reply(s, 200, uploads_list());
    } else if (!done) {
        reply(s, 200, backend_->health());
    } else {
        // Health asks the canonical sites over loopback (control/probe.hpp) on a thread of its own,
        // never on this worker, which may be the one that has to answer: the reply comes back here.
        backend_->health_async([this, &s, done](json::Value v) {
            reply(s, 200, v);
            done();
        });
        return true;
    }
    return false;
}

// ---- mutations (F3) ----

namespace {

std::string now_stamp() {
    std::tm tm{};
    const std::time_t now = std::time(nullptr);
    ::localtime_r(&now, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

json::Value strings(const std::vector<std::string>& v) {
    json::Value a = json::Value::array();
    for (const auto& x : v) a.push(x);
    return a;
}

// The load's notes on a changed site's path redirects, as the reload just judged them with its
// protections, refuse patterns and ports, in path_check's preview's form (the alpha.83 report: a chain
// was noted by -t, health and site_show, and the answer of the change that made it said nothing).
void add_redirect_notes(json::Value& answer, const Config& running, std::string_view domain) {
    if (const SiteConfig* site = control::find_site(running, domain); site && !site->redirect_notes.empty())
        answer.set("redirect_notes", control::redirect_notes_json(*site));
    // Its response header rules likewise (docs/headers.md 7, alpha.94): a CSP set over an application's
    // own, X-XSS-Protection turned on.
    if (const SiteConfig* site = control::find_site(running, domain); site && !site->header_notes.empty())
        answer.set("response_header_notes", control::header_notes_json(*site));
    // Its rewrite rules likewise (docs/design-rewrite.md 8): a rule that takes every path, one a pattern
    // answers first, one never asked, a result the site refuses.
    if (const SiteConfig* site = control::find_site(running, domain); site && !site->rewrite_notes.empty())
        answer.set("rewrite_notes", control::rewrite_notes_json(*site));
}

json::Value problems_json(const std::vector<control::Problem>& problems) {
    json::Value a = json::Value::array();
    for (const auto& p : problems) {
        json::Value v = json::Value::object().set("code", p.code).set("detail", p.detail);
        if (!p.run_as_root.empty()) v.set("run_as_root", p.run_as_root);
        v.set("blocks", p.blocks);
        a.push(std::move(v));
    }
    return a;
}

// What the reload would refuse in the file of a change, for its dry run. A certificate that is not there is a problem named
// already; a root the change makes or hands over first is judged as it will be.
std::string refused_after(const std::vector<control::Problem>& problems, const Config& cfg, const std::filesystem::path& file, const std::string& text,
                          const std::string& root, Config* loaded) {
    bool first = false;
    for (const auto& p : problems) {
        if (p.code == "certificate_missing") return {};
        first = first || p.code == "root_missing" || p.code == "root_unreadable";
    }
    return control::load_refusal(cfg, file, text, loaded, first ? root : std::string());
}

// Whether the provisioning helper fixes, in the real run, every problem that blocks the dry run (the account, the
// site's layout): such a dry run answers helper_fixes, and a change waiting for approval is stored, not answered
// 409 with root's commands (before alpha.133 a gated site_create that needed provisioning could not be queued).
bool helper_fixes_all(const std::vector<control::Problem>& problems, bool available) {
    bool any = false;
    for (const auto& p : problems)
        if (p.blocks) {
            if (p.fix.is_null()) return false;
            any = true;
        }
    return available && any;
}

json::Value commands_of(const std::vector<control::Problem>& problems, bool blocking_only) {
    json::Value a = json::Value::array();
    for (const auto& p : problems)
        if (!p.run_as_root.empty() && (!blocking_only || p.blocks)) a.push(p.run_as_root);
    return a;
}

// The credential files of a site, relative to its directory, for the writers: what the
// hosting rule checks (secret_paths), restricted to what lies below the site's directory.
json::Value site_secrets(const SiteConfig& site, const std::string& site_root) {
    json::Value a = json::Value::array();
    for (const auto& abs : secret_paths(site))
        if (abs.size() > site_root.size() + 1 && abs.compare(0, site_root.size(), site_root) == 0 && abs[site_root.size()] == '/')
            a.push(abs.substr(site_root.size() + 1));
    return a;
}

// A site's request-body limit as a next step: the first upload above it is a 413 the
// application never sees (2026-09-27 report: a 2.75 MB book cover on the 1 MB default).
// Only while the site runs on the server's default: a limit set for the site was a choice
// already (alpha.33 report: a site at 100 MB was told how to raise it to 100 MB).
std::string body_limit_step(const SiteConfig& site, const Config& cfg) {
    if (site.max_body_size) return "";
    return "this site accepts request bodies (uploads included) up to " + control::size_text(body_limit_of(site, cfg)) +
           ", the server's default; larger ones get 413 before the application sees them: site_update with settings {max_body_size: \"100MB\"} raises it, "
           "up to [control] site_limits";
}

struct SiteFacts {
    bool rails_root = false;
    bool python_root = false;  // a Django or Wagtail site's whole project (2026-09-28)
    bool node_root = false;    // a Node site's whole application (2026-09-28)
    bool binary_root = false;  // a Laravel Rust or Go site's whole release (docs/design-site-operations.md 28.6)
    bool helper = false;       // the provisioning helper runs: the units are site_service install's (F14)
    std::string key, ruby_dir, node_dir, body_step, app, project, entry, home;
    std::string approver;      // who approved the install (its binary becomes the site's approved one)
    std::string served_sub;    // the served root's path below the project directory (Laravel's public), "" when they are one
};

// The hosting-rule errors of the configuration on disk, as a set: a writer compares the
// state before and after what it wrote, so its answer never says ok to a state the
// validator refuses, and a problem that was there before is not blamed on the call.
std::vector<std::string> validation_errors(ControlBackend& backend) {
    std::vector<std::string> out;
    const json::Value v = backend.validate();
    for (const auto& e : v["errors"].items())
        if (e.is_string()) out.push_back(e.str());
    // A site file the next load would set aside counts as refused too (design section 26): a
    // credential file left readable by others sets its site aside instead of failing the load.
    for (const auto& h : v["held_back"].items())
        if (h["error"].is_string()) out.push_back(h["file"].str() + ": " + h["error"].str());
    return out;
}

// Errors in `after` that were not in `before`.
json::Value new_errors(const std::vector<std::string>& before, const std::vector<std::string>& after) {
    json::Value a = json::Value::array();
    for (const auto& e : after)
        if (std::find(before.begin(), before.end(), e) == before.end()) a.push(e);
    return a;
}

// A managed site's rules.auth needs a user to log in with (2026-10-09, design section 25): the
// loader refuses a rule whose users file is missing or empty, so the answer says what to do first
// instead of a refused reload. Null when the change may go on; `warnings` gets what the user should
// know (every user locked or expired: the rule asks and nobody gets in).
json::Value auth_users_needed(const control::SiteSpec& spec, const Config& cfg, bool helper, json::Value& warnings) {
    bool needs = false;
    if (spec.rules.is_object())
        for (const auto& r : spec.rules["auth"].items()) needs = needs || !r["open"].boolean();
    if (!needs) return {};
#ifdef AGENSIO_HAS_AUTH
    const json::Value d = authusers::describe(authusers::dir_of(cfg.config_path), spec.domain, helper ? 0 : ::geteuid(), std::time(nullptr));
    if (!d["ok"].boolean())
        return json::Value::object().set("ok", false)
            .set("error", "rules.auth reads the site's users file, which is refused: " + std::string(d.get("error")))
            .set("hint", "the file is root's (" + authusers::file_of(authusers::dir_of(cfg.config_path), spec.domain) + "); site_auth_users shows what the tools read");
    if (d["users"].items().empty())
        return json::Value::object().set("ok", false)
            .set("error", "rules.auth needs a user first: with no user nobody could log in, and the configuration would not load")
            .set("next_steps", json::Value::array().push("site_auth_user_set " + spec.domain + " USER with generate: true (in a terminal: agensio ctl site-auth-user-set " +
                                                         spec.domain + " USER --generate), then this change again"));
    std::size_t can = 0;
    for (const auto& u : d["users"].items()) can += !u["locked"].boolean() && !u["expired"].boolean();
    if (can == 0)
        warnings.push("auth: every user of the site's users file is locked or expired, so the rule asks and nobody can log in until one is unlocked or "
                      "given a later expires (site_auth_users lists them)");
    return {};
#else
    (void)cfg;
    (void)helper;
    (void)warnings;
    return json::Value::object().set("ok", false).set("error", "rules.auth needs a build with password support (libxcrypt and OpenSSL)");
#endif
}

json::Value decisions_json(const std::vector<control::Decision>& needs) {
    json::Value a = json::Value::array();
    for (const auto& d : needs) {
        json::Value v = json::Value::object().set("field", d.field).set("question", d.question).set("suggestion", d.suggestion);
        if (!d.options.empty()) v.set("options", strings(d.options));
        a.push(std::move(v));
    }
    return a;
}

// A POST to the site's environment that only reveals values: what an approved reveal replays.
bool env_reveal_only(const json::Value& body) {
    return body["reveal"].is_array() && body["set"].is_null() && body["unset"].is_null() && body["generate"].is_null();
}

// The commands whose handler answers dry_run without changing anything. Any other must refuse a dry run
// before it runs (the alpha.125 report: the gate lets a dry run through unapproved for its handler to
// answer, and the environment, a reveal, the trash and a site's disable read no dry_run, so they ran,
// the gated ones without a person's approval; ctl's --dry-run, which needs no --yes, ran disable,
// enable, delete and reload unconfirmed).
bool has_dry_run(std::string_view path, std::string_view action, const json::Value& body) {
    if (path == "/v1/sites") return true;
    if (!path.starts_with("/v1/sites/")) return false;
    if (action.empty() || action == "install" || action == "copy" || action == "task" || action == "file" || action == "service") return true;
    return action == "env" && !env_reveal_only(body);
}

}  // namespace

bool ControlHandler::mutate(Stream& s, WorkerState& ws, std::string_view path, std::function<void()>& done) {
    (void)ws;
    const bool site_path = path.starts_with("/v1/sites/");
    const bool upload_path = path.starts_with("/v1/uploads/");
    const bool trash_path = path.starts_with("/v1/trash/");
    std::string_view name, action;
    if (site_path || upload_path || trash_path) {
        name = path.substr(site_path ? 10 : upload_path ? 12 : 10);
        const std::size_t slash = name.find('/');
        if (slash != std::string_view::npos) {
            action = name.substr(slash + 1);
            name = name.substr(0, slash);
        }
    }
    if (path == "/v1/status" || path == "/v1/config/validate" || path == "/v1/logs" || path == "/v1/health" || path == "/v1/presets" ||
        path == "/v1/uploads" || path == "/v1/settings" || path == "/v1/config/reference" || (site_path && action == "settings")) {
        s.response.headers.add("Allow", "GET, HEAD");
        reply(s, 405, json::Value::object().set("error", "method not allowed"));
        return false;
    }
    if (path == "/v1/approvals" || path.starts_with("/v1/approvals/")) {
        // The code is the confirmation here; no confirm field is asked for (docs/design-site-operations.md 27.4).
        if (!require(s, Role::admin, path.substr(4))) return false;
        json::Value body = json::Value::object();
        std::string err;
        if (!s.response.buffer.empty() && (!json::parse(s.response.buffer, body, err) || !body.is_object())) {
            reply(s, 400, json::Value::object().set("error", "body must be a JSON object: " + err));
            return false;
        }
        return approvals_post(s, ws, path == "/v1/approvals" ? std::string_view() : path.substr(14), body, done);
    }
    const bool known = path == "/v1/reload" || path == "/v1/sites" || path == "/v1/logs/reopen" ||
                       (site_path && !name.empty() && (action.empty() || action == "disable" || action == "enable" ||
                                                       action == "delete" || action == "renew" || action == "install" || action == "copy" ||
                                                       action == "task" || action == "env" || action == "auth-users" || action == "auth-users/delete" ||
                                                       action == "file" || action == "service")) ||
                       (upload_path && !name.empty() && action == "delete") || (trash_path && !name.empty() && (action == "restore" || action == "delete")) ||
                       path == "/v1/trash/expire";
    if (!known) {
        reply(s, 404, json::Value::object().set("error", "unknown command").set("path", std::string(path)));
        return false;
    }
    // A site's service started, stopped or restarted is the operator's (design decision 7); its install the admin's, below.
    const Role needed = (path == "/v1/reload" || path == "/v1/logs/reopen" || action == "renew" || action == "service" || upload_path) ? Role::operator_ : Role::admin;
    if (!require(s, needed, path.substr(4))) return false;
    json::Value body = json::Value::object();
    std::string err;
    if (!s.response.buffer.empty() && (!json::parse(s.response.buffer, body, err) || !body.is_object())) {
        reply(s, 400, json::Value::object().set("error", "body must be a JSON object: " + err));
        return false;
    }
    // Putting a site's units in place makes its application run at every boot: the admin's (F14, docs/design-site-operations.md 28.9).
    if (action == "service" && body.get("action") == "install" && !require(s, Role::admin, path.substr(4))) return false;
    if (!body["dry_run"].is_null() && (body["dry_run"].type() != json::Value::Type::boolean || (body["dry_run"].boolean() && !has_dry_run(path, action, body)))) {
        reply(s, 400, json::Value::object().set("error", "POST " + std::string(path) + " has no dry run: nothing was done")
                          .set("hint", "without dry_run the call makes the change, after a person's approval where one is needed"));
        return false;
    }
    // A site asked to take its own copy of a preset without confirm gets the check of it, a dry run whose summary
    // says whether the site keeps working and what to look at later (2026-12-23): the copy itself takes confirm.
    if (site_path && action.empty() && !body["from_preset"].is_null() && !body["confirm"].boolean() && body["dry_run"].is_null()) body.set("dry_run", true);
    // A dry run changes nothing, so it needs no confirm, through the API and MCP as through ctl since
    // alpha.122 (the alpha.125 report: the agent had to claim the user's agreement to preview a change);
    // only a command that has one gets here with dry_run set.
    if (!body["confirm"].boolean() && !body["dry_run"].boolean()) {
        reply(s, 428, json::Value::object().set("error", "confirm required")
                          .set("hint", "this command changes the server; send {\"confirm\": true, \"reason\": \"...\"} once the user agreed"));
        return false;
    }
    const std::string reason(body.get("reason"));
    const std::string what = std::string(path.substr(4)) + (reason.empty() ? "" : " (" + reason + ")");
    if (!backend_) {
        reply(s, 503, json::Value::object().set("error", "no backend"));
        return false;
    }
    // The gate (docs/design-site-operations.md 27.2): a change that can run code, move a secret or data
    // off the host, grant access or destroy beyond undo is stored, not run, until a person approves it
    // with a code from their authenticator app; a dry run runs and says it would wait. Only the approved
    // change run_approved runs passes (approving_), whatever the request says about itself.
    // site_create and site_update ask it themselves, once they know the site as it would be.
    if (!approving_ && path != "/v1/sites" && !(site_path && action.empty())) {
        control::ApprovalContext actx;
        actx.secret_read = site_path && action == "file" && body.get("op") == "read" && secret_file(name, body.get("path"));
        if (site_path && action == "install") actx.release_binary = release_binary(name, body);
        if (const auto answered = gate(s, ws, path, action, body, control::approval_reasons(path, action, body, actx), done)) return *answered;
    }
    if (path == "/v1/reload") {
        // The reload with the PHP pools around it (docs/design-php-versions.md 6.1), the answer waiting for
        // them when the caller can.
        const bool can_wait = static_cast<bool>(done);
        auto after = [this, &s, what, done](ReloadOutcome o) {
            if (!o.ok) {
                audit_peer(s, what, o.error);
                reply(s, 409, refused_reload(o.error, o).set("ok", false));
                if (done) done();
                return;
            }
            // Site files set aside (design section 26): the reload applied the rest; say which and why.
            // Restart-only keys changed on disk keep their running values: say which (the alpha.61
            // report's finding 3; before, only the error log, validate and health named them).
            json::Value held = json::Value::array();
            std::string note, message = "configuration reloaded";
            for (const auto& h : backend_->running().held_back) {
                held.push(json::Value::object().set("file", h.file).set("site", h.site.empty() ? json::Value() : json::Value(h.site)).set("error", h.error)
                              .set("keeps_running_version", h.carried).set("hosting_rule", h.hosting).set("certificate", h.certificate).set("php", h.php));
                note += "; set aside: " + (h.site.empty() ? h.file : "site " + h.site + " of " + h.file) + ": " + h.error;
            }
            if (!held.items().empty()) message += "; site files set aside, see held_back";
            const std::vector<std::string> restart = backend_->restart_pending();
            if (!restart.empty()) {
                std::string keys;
                for (const auto& k : restart) keys += (keys.empty() ? "" : ", ") + k;
                message += "; " + keys + " changed on disk and take effect at a restart (systemctl restart agensio), see restart_needed";
                note += "; restart needed for " + keys;
            }
            audit_peer(s, what, "ok" + note);
            json::Value answer = json::Value::object().set("ok", true).set("message", message).set("held_back", std::move(held))
                                     .set("restart_needed", strings(restart));
            json::Value pools_done = json::Value::array();
            std::vector<std::string> steps;
            pool_report(s, o, {}, what, pools_done, steps);
            // HTTP/3 a restart would not bind (alpha.112): the cause and its fix, never a restart.
            for (const auto& w : backend_->h3_unbound()) {
                answer.set("message", std::string(answer.get("message")) + "; HTTP/3 on udp " + w.address + " is not served, see next_steps");
                steps.push_back("HTTP/3 on udp " + w.address + " is not served: " + control::h3_bind_words(w) + ". Fix: " + w.fix);
            }
            if (!pools_done.items().empty()) answer.set("done", pools_done);
            if (!steps.empty()) answer.set("next_steps", strings(steps));
            reply(s, 200, answer);
            if (done) done();
        };
        reload_then({}, ReloadOptions{body["cut_requests"].boolean(), body["ignore_requirements"].boolean()}, can_wait, std::move(after));
        return can_wait;
    }
    if (path == "/v1/logs/reopen") {
        const json::Value failed = backend_->reopen_logs();
        if (failed.items().empty()) {
            audit_peer(s, what, "ok");
            reply(s, 200, json::Value::object().set("ok", true));
            return false;
        }
        // A file that did not open again keeps its previous descriptor (the alpha.129 report, P3: answered
        // ok): its lines go on into the rotated file, which the next rotation compresses and removes.
        audit_peer(s, what, std::to_string(failed.items().size()) + " file(s) not reopened");
        reply(s, 409, json::Value::object().set("ok", false).set("failed", failed)
                          .set("error", "some log files did not open again; their lines go on into the files opened before (the rotated ones), "
                                        "which logrotate's next run compresses and removes; health says log_reopen_failed until a reopen opens them"));
        return false;
    }
    if (trash_path || path == "/v1/trash/expire") {
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "the trash needs an asynchronous caller"));
            return false;
        }
        if (path == "/v1/trash/expire") {
            backend_->provision_async(json::Value::object().set("op", "trash_expire"), [this, &s, what, done](json::Value r) {
                audit_peer(s, what, r["ok"].boolean() ? "removed " + std::to_string(r["removed"].items().size()) + " expired entr" +
                                                                (r["removed"].items().size() == 1 ? "y" : "ies")
                                                          : "failed: " + std::string(r.get("error")));
                reply(s, r["ok"].boolean() ? 200 : 409, r);
                done();
            });
            return true;
        }
        if (!provision::valid_trash_entry(name)) {
            reply(s, 400, json::Value::object().set("error", "not a trash entry's name (trash lists them: <domain>-<date>-<time>)"));
            return false;
        }
        if (action == "restore") trash_restore(s, ws, path, name, body, what, std::move(done));
        else trash_delete(s, name, what, std::move(done));
        return true;
    }
    if (path == "/v1/sites") return site_create(s, ws, body, what, done);
    if (upload_path) {
        upload_delete(s, name, what);
        return false;
    }
    if (action.empty()) return site_update(s, ws, name, body, what, done);
    if (action == "renew") {
        std::string error, message;
        const bool ok = backend_->renew_certificate(name, error, message);
        const SiteConfig* site = control::find_site(backend_->running(), name);
        const bool automatic = site && site->tls && site->tls->automatic;
        audit_peer(s, what, ok ? (automatic ? std::string("ordering") : message) : error);
        // An order runs on (202); a site's own files were loaded now (200, what happened).
        if (ok) reply(s, automatic ? 202 : 200, json::Value::object().set("ok", true).set("message", message));
        else reply(s, 409, json::Value::object().set("ok", false).set("error", error));
        return false;
    }
    if (action == "file") {
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "files need an asynchronous caller"));
            return false;
        }
        site_files(s, name, body, what, std::move(done));
        return true;
    }
    if (action == "service") {
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "a service action needs an asynchronous caller"));
            return false;
        }
        site_service_action(s, name, body, what, std::move(done));
        return true;
    }
    if (action == "install" || action == "copy" || action == "task" || action == "env") {
        if (!done) {  // no way to defer: answered synchronously as a refusal
            reply(s, 503, json::Value::object().set("error", "install, copy, task and env need an asynchronous caller"));
            return false;
        }
        if (action == "copy") site_copy(s, name, body, what, std::move(done));
        else if (action == "task") site_task(s, name, body, what, std::move(done));
        else if (action == "env" && env_reveal_only(body)) {
            if (!approving_) {  // the gate queues every other: never a value without a person's approval
                reply(s, 400, json::Value::object().set("error", "a value is revealed with GET ?reveal=NAME, which waits for a person's approval"));
                done();
                return true;
            }
            const json::Value reveal = body["reveal"];  // an approved reveal, replayed (handle_deferred queued it)
            site_env_show(s, name, std::move(done), &reveal);
        }
        else if (action == "env") site_env_set(s, name, body, what, std::move(done));
        else site_install(s, name, body, what, std::move(done));
        return true;
    }
    if (action == "auth-users" || action == "auth-users/delete") {
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "auth-users needs an asynchronous caller"));
            return false;
        }
        site_auth_user_change(s, name, body, action == "auth-users/delete", what, std::move(done));
        return true;
    }
    // A site with units agensio put in place (F14, docs/design-site-operations.md 28.9) loses them first, while the
    // configuration on disk still names it (the helper renders them from there): stopped, disabled and deleted, then the
    // delete goes on as asked. Its answer says what went.
    if (action == "delete" && done && !units_removed_.count(&s)) {
        const SiteConfig* sc = control::find_site(backend_->running(), name);
        if (sc && backend_->provision_available() && (service_app(sc->app) || site_scheduler(*sc))) {
            units_removed_[&s] = std::string();
            remove_units(sc->server_names.front(), [this, &s, &ws, path = std::string(path), done](std::string note) mutable {
                units_removed_[&s] = std::move(note);
                // Kept until the delete has answered (its answer reads it), then gone, whichever way it ends.
                std::function<void()> d = [this, &s, done] {
                    units_removed_.erase(&s);
                    done();
                };
                if (!mutate(s, ws, path, d)) d();
            });
            return true;
        }
    }
    if (action == "delete" && body["files"].boolean()) {
        // With its files (F12b): everything into the trash, then the site file goes and the
        // configuration reloads; deferred like an install, since the helper does the moves.
        if (!done) {
            reply(s, 503, json::Value::object().set("error", "delete with files needs an asynchronous caller"));
            return false;
        }
        site_trash(s, name, what, std::move(done));
        return true;
    }
    return site_toggle(s, name, action, what, done);
}

// ---- the trash (F12b) ----

namespace {

std::string size_words(double bytes) {
    char buf[32];
    if (bytes >= 1024.0 * 1024 * 1024) std::snprintf(buf, sizeof buf, "%.1f GB", bytes / (1024.0 * 1024 * 1024));
    else if (bytes >= 1024.0 * 1024) std::snprintf(buf, sizeof buf, "%.1f MB", bytes / (1024.0 * 1024));
    else if (bytes >= 1024.0) std::snprintf(buf, sizeof buf, "%.0f KB", bytes / 1024.0);
    else std::snprintf(buf, sizeof buf, "%.0f bytes", bytes);
    return buf;
}

}  // namespace

// A site deleted with its files: the helper moves the site's directory, the account's state
// directory (or the site's virtualenv), its logs and its environment file into the trash and
// keeps the site file's text in the manifest; then the site file goes and the configuration
// reloads. A reload that fails brings everything back. The account is kept.
void ControlHandler::site_trash(Stream& s, std::string_view name, std::string_view what, std::function<void()> done) {
    const Config& cfg = backend_->running();
    const SiteConfig* site = control::find_site(cfg, name);
    if (!site) {
        reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
        done();
        return;
    }
    if (!backend_->provision_available()) {
        reply(s, 409, json::Value::object()
                          .set("error", "deleting a site with its files needs the provisioning helper (agensio started as root with [control] provision), which moves them into root's trash")
                          .set("hint", "site_delete without files removes the configuration alone; the files are then removed by hand"));
        done();
        return;
    }
    if (busy(s)) {
        done();
        return;
    }
    const std::string key = site->server_names.front();
    const std::filesystem::path file = control::site_file(cfg, key);
    audit_peer(s, what, "moving the site's files into the trash");
    backend_->provision_async(json::Value::object().set("op", "site_trash").set("site", key), [this, &s, what = std::string(what), key, file, done](json::Value r) {
        if (!r["ok"].boolean()) {
            audit_peer(s, what, "refused: " + std::string(r.get("error")));
            reply(s, 409, r);
            done();
            return;
        }
        // The files are in the trash, the site file's text with them: it goes, and the configuration reloads. A disabled one
        // of the same name, put there by hand, stays as FILE.bak.
        std::error_code ec;
        std::filesystem::remove(file, ec);
        if (std::filesystem::exists(file.string() + ".disabled", ec)) std::filesystem::rename(file.string() + ".disabled", file.string() + ".bak", ec);
        // The reload with the PHP pools around it (docs/design-php-versions.md 6.1): the site's pool goes
        // after the switch, in the answer.
        backend_->reload_async({}, ReloadOptions{}, [this, &s, what, key, r, done](ReloadOutcome o) {
            if (!o.ok) {
                // The restore brings back the files and the site file with them, so nothing is half done.
                const std::string entry(r.get("entry"));
                const json::Value back = backend_->provision(json::Value::object().set("op", "site_restore").set("entry", entry));
                const std::string left = back["ok"].boolean() ? "" : std::string(back.get("error"));
                audit_peer(s, what, "reload refused (" + o.error + "); files " + (left.empty() ? "restored" : "NOT restored: " + left));
                reply(s, 409, refused_reload(left.empty() ? "reload refused; the site and its files were put back"
                                                          : "reload refused, and the site and its files are still in the trash (" + left + "): site_restore " + entry +
                                                                " brings them back once the configuration loads", o)
                                  .set("ok", false).set("files_restored", left.empty()));
                done();
                return;
            }
            forget_binary(key);  // its approved binary went into the trash with it; a restore asks again
            std::string moved;
            for (const auto& p : r["pieces"].items()) moved += (moved.empty() ? "" : ", ") + std::string(p.get("from"));
            audit_peer(s, what, "deleted with its files: " + moved + " -> " + std::string(r.get("directory")) + "; the account " +
                                    (r.get("account").empty() ? std::string("(none)") : std::string(r.get("account")) + " kept"));
            json::Value body = json::Value::object().set("ok", true).set("action", "delete").set("files", true).set("site", key).set("entry", r["entry"])
                                   .set("trash", r["directory"]).set("pieces", r["pieces"]).set("deleted_at", r["deleted_at"]).set("expires_at", r["expires_at"]);
            std::vector<std::string> steps;
            steps.push_back("site_restore " + std::string(r.get("entry")) + " brings the site and every file back, into an empty place only; trash_list shows what the trash holds");
            if (r["expires_at"].is_null()) steps.push_back("the entry stays until trash_delete removes it ([control] trash_keep = 0)");
            else steps.push_back("the entry is removed on " + std::string(r.get("expires_at")) + " ([control] trash_keep); trash_delete removes it sooner");
            if (!r.get("account").empty())
                steps.push_back("the account " + std::string(r.get("account")) + " is kept (a restore needs its uid); once the entry is gone" +
                                (r["account_shared"].boolean() ? ", other sites still use it" : ", root may remove it: userdel " + std::string(r.get("account"))));
            json::Value done_now = json::Value::array();
            if (const auto u = units_removed_.find(&s); u != units_removed_.end() && !u->second.empty()) done_now.push(u->second);
            pool_report(s, o, {}, what, done_now, steps);
            if (!r["run_as_root"].items().empty()) body.set("run_as_root", r["run_as_root"]);
            for (const auto& p : protection_steps()) steps.push_back(p);
            body.set("next_steps", strings(steps));
            if (!done_now.items().empty()) body.set("done", done_now);
            reply(s, 200, body);
            done();
        });
    });
}

// A world-readable file the server reads itself (the kept ruleset, the installed jail), up to
// 1 MB; nullopt when absent or unreadable.
static std::optional<std::string> read_whole_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::string text;
    char buf[65536];
    while (in.read(buf, sizeof buf) || in.gcount() > 0) {
        text.append(buf, static_cast<std::size_t>(in.gcount()));
        if (text.size() > (1u << 20)) break;
    }
    return text;
}

void ControlHandler::protection_show(Stream& s, std::function<void()> done) {
    const control::ProtectionInput in = control::protection_input(backend_->running());
    auto finish = [this, &s, done, in](json::Value probe_reply) {
        control::ProtectionFiles files;
        files.firewall_file = read_whole_file(in.firewall_file);
        files.installed_jail = read_whole_file(std::string(control::kJailFile));
        for (const auto& f : control::installed_filter_paths()) files.installed_filters.push_back(read_whole_file(f));
        reply(s, 200, control::protection_report(in, control::read_probe(probe_reply, in), files));
        done();
    };
    if (!in.exposed || in.host_protection == "off")
        finish(json::Value::object().set("ok", false).set("error", in.exposed ? "[control] host_protection = \"off\": the host is not checked" : "every listener is on loopback: nothing to check"));
    else
        backend_->helper_async(json::Value::object().set("op", "host_protection"), finish);
}

// 2026-10-02 alpha.43 addendum: a login path added through site_update was not counted until
// root rendered the jail again, and the answer said nothing. Only files root installed are
// judged (the jail at /etc/fail2ban/jail.d/agensio.conf, its filters, the kept ruleset <config
// dir>/firewall.nft), as health judges them (control::protection_steps); a host without them hears
// it from health instead.
std::vector<std::string> ControlHandler::protection_steps() {
    const control::ProtectionInput in = control::protection_input(backend_->running());
    control::ProtectionFiles files;
    files.firewall_file = read_whole_file(in.firewall_file);
    files.installed_jail = read_whole_file(std::string(control::kJailFile));
    for (const auto& f : control::installed_filter_paths()) files.installed_filters.push_back(read_whole_file(f));
    return control::protection_steps(in, files);
}

void ControlHandler::trash_list(Stream& s, std::function<void()> done) {
    backend_->helper_async(json::Value::object().set("op", "trash_list"), [this, &s, done](json::Value r) {
        if (r["busy"].boolean()) {
            reply(s, 503, json::Value::object().set("error", "the provisioning helper did not answer in time (other reads before this one, or a task or an install on a server whose reader did not start); ask again").set("busy", true));
        } else if (!r["ok"].boolean()) {
            reply(s, 409, r);
        } else {
            double total = 0;
            for (const auto& e : r["entries"].items()) total += e["bytes"].num();
            r.set("total_bytes", total).set("total", size_words(total));
            r.set("hint", r["entries"].items().empty()
                              ? std::string("the trash is empty: site_delete with files: true puts a site's directory, logs, environment and account state here")
                              : "site_restore ENTRY brings one back into an empty place; trash_delete ENTRY removes it now; entries expire after [control] trash_keep days "
                                "(the hourly expiry, or agensio ctl trash-expire); an account_in_use of false means no site uses that account any more, and root may "
                                "remove it once the entry is gone (userdel)");
            reply(s, 200, r);
        }
        done();
    });
}

// `port_with`: the site that has the port of this one's application too, as a person approved it; "" at first.
void ControlHandler::trash_restore(Stream& s, WorkerState& ws, std::string_view path, std::string_view entry, const json::Value& body, std::string_view what,
                                   std::function<void()> done, std::string_view port_with) {
    if (!backend_->provision_available()) {
        reply(s, 409, json::Value::object().set("error", "the trash is the provisioning helper's (agensio started as root with [control] provision)"));
        done();
        return;
    }
    if (port_with.empty()) audit_peer(s, what, "restoring from the trash");
    backend_->provision_async(json::Value::object().set("op", "site_restore").set("entry", std::string(entry)).set("port_with", std::string(port_with)),
                              [this, &s, &ws, path = std::string(path), entry = std::string(entry), body, what = std::string(what), done,
                               approved = approving_ ? approving_->id : std::string()](json::Value r) mutable {
        if (const std::string with(r.get("port_with")); !r["ok"].boolean() && !with.empty()) {  // nothing moved: a person is asked first
            approving_ = approved.empty() ? nullptr : approvals_.find(approved, std::time(nullptr));  // run_approved set it for the call that asked
            const auto answered = gate(s, ws, path, "restore", body, {std::string(r.get("error"))}, done);
            if (answered) done();
            else trash_restore(s, ws, path, entry, body, what, done, with);
            approving_ = nullptr;
            return;
        }
        if (!r["ok"].boolean()) {
            audit_peer(s, what, "refused: " + std::string(r.get("error")));
            reply(s, 409, r);
            done();
            return;
        }
        // The restored site file must load: set aside, the answer says the reload was refused. The reload
        // with the PHP pools around it (docs/design-php-versions.md 6.1): the site's pool is up before it is
        // served again.
        const std::string must = control::site_file(backend_->running(), r.get("site")).string();
        backend_->reload_async(must, ReloadOptions{}, [this, &s, what, r, done](ReloadOutcome o) mutable {
            std::string back;
            for (const auto& p : r["restored"].items()) back += (back.empty() ? "" : ", ") + std::string(p.get("path"));
            audit_peer(s, what, "restored " + std::string(r.get("site")) + ": " + back + (o.ok ? "" : "; reload refused: " + o.error));
            std::vector<std::string> steps;
            json::Value done_now = json::Value::array();
            if (o.ok) pool_report(s, o, r.get("site"), what, done_now, steps);
            if (service_app(r.get("app")) && !r.get("account").empty())
                steps.push_back("the application's service was removed with the site: site_service_unit " + std::string(r.get("site")) + " renders it again for root");
            for (const auto& p : protection_steps()) steps.push_back(p);
            r.set("next_steps", strings(steps));
            if (!done_now.items().empty()) r.set("done", done_now);
            if (!o.ok) {
                json::Value v = refused_reload("the files and the site file are back, but the reload was refused; health lists what to fix", o);
                for (const auto& [k, val] : v.members()) r.set(k, val);
                reply(s, 409, r.set("ok", false));
            } else {
                reply(s, 200, r);
            }
            done();
        });
    });
}

void ControlHandler::trash_delete(Stream& s, std::string_view entry, std::string_view what, std::function<void()> done) {
    if (!backend_->provision_available()) {
        reply(s, 409, json::Value::object().set("error", "the trash is the provisioning helper's (agensio started as root with [control] provision)"));
        done();
        return;
    }
    backend_->provision_async(json::Value::object().set("op", "trash_delete").set("entry", std::string(entry)), [this, &s, what = std::string(what), done](json::Value r) {
        audit_peer(s, what, r["ok"].boolean() ? "removed for good" : "refused: " + std::string(r.get("error")));
        reply(s, r["ok"].boolean() ? 200 : 409, r);
        done();
    });
}

// ---- uploads and installs (F9) ----

namespace {

struct UploadState {
    int fd = -1;
    std::string path, final_path, name;
    std::uint64_t bytes = 0;
    char chunk[64 * 1024];
    ~UploadState() {
        if (fd >= 0) {
            ::close(fd);
            std::error_code ec;
            std::filesystem::remove(path, ec);  // an upload that did not complete leaves nothing
        }
    }
};

}  // namespace

void ControlHandler::upload_receive(Stream& s, std::string_view name, std::function<void()> done) {
    if (!require(s, Role::operator_, "uploads/" + std::string(name))) {
        done();
        return;
    }
    if (!install::valid_upload_name(name)) {
        reply(s, 400, json::Value::object().set("error", "the upload name must be a plain file name: letters, digits, '.', '_', '-', not starting with a dot"));
        done();
        return;
    }
    const std::string dir = backend_ ? backend_->uploads_dir() : "";
    if (dir.empty()) {
        reply(s, 503, json::Value::object().set("error", "uploads are off: the server has no writable state directory (see the error log at start)"));
        done();
        return;
    }
    if (!s.request.has_body || !s.request.body) {
        reply(s, 400, json::Value::object().set("error", "an upload needs a body"));
        done();
        return;
    }
    auto st = std::make_shared<UploadState>();
    st->name = std::string(name);
    st->final_path = dir + "/" + st->name;
    st->path = dir + "/." + st->name + ".part";  // no upload's name begins with a dot
    st->fd = ::open(st->path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (st->fd < 0) {
        reply(s, 500, json::Value::object().set("error", "cannot create " + st->path + ": " + std::strerror(errno)));
        done();
        return;
    }
    audit_peer(s, "uploads/" + st->name, "receiving");
    auto step = std::make_shared<std::function<void()>>();
    *step = [this, &s, st, weak = std::weak_ptr<std::function<void()>>(step), done]() {  // weak: see start()
        std::shared_ptr<std::function<void()>> step = weak.lock();
        if (!step) return;
        s.request.body->async_read(st->chunk, sizeof st->chunk, [this, &s, st, step, done](std::error_code ec, std::size_t n) {
            if (ec) {
                audit_peer(s, "uploads/" + st->name, "aborted: " + ec.message());
                return;  // the connection handles a vanished client; the .part file goes with the state
            }
            if (n == 0) {
                std::error_code fec;
                bool ok = ::fsync(st->fd) == 0;
                ::close(st->fd);
                st->fd = -1;
                if (ok) {
                    std::filesystem::rename(st->path, st->final_path, fec);
                    ok = !fec;
                }
                if (!ok) {
                    std::filesystem::remove(st->path, fec);
                    audit_peer(s, "uploads/" + st->name, "failed to store");
                    reply(s, 500, json::Value::object().set("error", "cannot store the upload"));
                } else {
                    audit_peer(s, "uploads/" + st->name, "stored " + std::to_string(st->bytes) + " bytes");
                    reply(s, 201, json::Value::object().set("ok", true).set("file", st->name).set("bytes", static_cast<double>(st->bytes))
                                      .set("hint", "install it with site-install NAME --file " + st->name));
                }
                done();
                return;
            }
            const char* p = st->chunk;
            std::size_t left = n;
            while (left > 0) {
                const ssize_t w = ::write(st->fd, p, left);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    reply(s, 507, json::Value::object().set("error", std::string("writing the upload: ") + std::strerror(errno)));
                    audit_peer(s, "uploads/" + st->name, std::string("write failed: ") + std::strerror(errno));
                    done();
                    return;
                }
                p += w;
                left -= static_cast<std::size_t>(w);
            }
            st->bytes += n;
            (*step)();
        });
    };
    (*step)();
}

json::Value ControlHandler::uploads_list() {
    json::Value list = json::Value::array();
    const std::string dir = backend_ ? backend_->uploads_dir() : "";
    if (!dir.empty()) {
        std::error_code ec;
        std::vector<std::filesystem::directory_entry> entries;
        // The iterator's increment throws on a read error; this one reports it (the memory-safety
        // review of 2026-11-19, M19), and the list ends there.
        for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) entries.push_back(*it);
        std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) { return a.path().filename() < b.path().filename(); });
        for (const auto& e : entries) {
            const std::string name = e.path().filename().string();
            if (!install::valid_upload_name(name) || !e.is_regular_file(ec)) continue;  // .part files and strangers are not offered
            struct stat st {};
            ::stat(e.path().c_str(), &st);
            char stamp[32];
            std::tm tm{};
            ::localtime_r(&st.st_mtime, &tm);
            std::strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%S", &tm);
            list.push(json::Value::object().set("file", name).set("bytes", static_cast<double>(st.st_size)).set("uploaded", stamp));
        }
    }
    return json::Value::object().set("uploads", list).set("directory", dir)
        .set("hint", dir.empty() ? "uploads are off: no writable state directory" : "agensio ctl upload NAME < archive.tar.gz adds one; site-install NAME --file FILE unpacks it into a site");
}

void ControlHandler::upload_delete(Stream& s, std::string_view name, std::string_view what) {
    const std::string dir = backend_->uploads_dir();
    if (!install::valid_upload_name(name) || dir.empty()) {
        reply(s, 404, json::Value::object().set("error", "no such upload").set("file", std::string(name)));
        return;
    }
    const std::string path = dir + "/" + std::string(name);
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || !std::filesystem::remove(path, ec)) {
        reply(s, 404, json::Value::object().set("error", "no such upload").set("file", std::string(name)));
        return;
    }
    audit_peer(s, what, "deleted");
    reply(s, 200, json::Value::object().set("ok", true).set("file", std::string(name)));
}

void ControlHandler::site_install(Stream& s, std::string_view name, const json::Value& body, std::string_view what, std::function<void()> done) {
    const Config& cfg = backend_->running();
    const SiteConfig* site = control::find_site(cfg, name);
    if (!site) {
        reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
        done();
        return;
    }
    const std::string app = site->app.empty() ? "static" : application(*site);  // a copy of a preset is filled as the preset's site is
    // A site whose tasks and units are its own takes no install without an account of its own (0.1.0-alpha.156, the owner's
    // decision): the files would be the server account's, which neither its tasks (refused, security page row 26) nor an
    // account given later (site_layout takes over the site's directories, never the files in them) could work on. First, so
    // the approval's dry run meets it and nobody is asked; a static or plain PHP site without an account still installs.
    if (site->user.empty() && control::account_required(app)) {
        reply(s, 409, json::Value::object().set("ok", false).set("error", control::needs_account_error("an install into a " + app + " site"))
                          .set("hint", "give the site its account while its directory is empty (site_update with user), then install"));
        done();
        return;
    }
    // The source: a URL, an upload, or the preset's official archive (with a version).
    std::string url(body.get("url")), file(body.get("file")), version(body.get("version"));
    if (url.empty() && file.empty()) {
        url = preset_source(app, version);
        if (url.empty()) {
            reply(s, 422, json::Value::object().set("error", "no source: give url (an https archive) or file (an upload)")
                              .set("hint", app == "laravel" ? "Laravel projects are created with composer, not from an archive; upload the project as a tarball or give the URL of one"
                                           : app == "redmine" ? "Redmine has no address for the newest release: give version (e.g. 7.0.1, digits and dots) and the sha256 redmine.org publishes"
                                                              : "this preset has no official download; give url or file")
                              .set("app", app));
            done();
            return;
        }
    }
    if (!url.empty() && !file.empty()) {
        reply(s, 400, json::Value::object().set("error", "give either url or file, not both"));
        done();
        return;
    }
    if (!url.empty() && !cfg.control.install) {
        reply(s, 403, json::Value::object().set("error", "downloads are off on this server ([control] install = false)")
                          .set("hint", "upload the archive with `agensio ctl upload NAME < file` and install with file: NAME"));
        done();
        return;
    }
    if (!url.empty() && !url.starts_with("https://")) {
        reply(s, 400, json::Value::object().set("error", "url must be https://"));
        done();
        return;
    }
    if (!file.empty() && !install::valid_upload_name(file)) {
        reply(s, 400, json::Value::object().set("error", "file must be the name of an upload (see uploads)"));
        done();
        return;
    }
    const std::string sha(body.get("sha256"));
    if (!sha.empty() && !install::valid_sha256(sha)) {
        reply(s, 400, json::Value::object().set("error", "sha256 must be 64 hex digits"));
        done();
        return;
    }
    // Where: the site's project directory (the configured root, above the served
    // subdirectory of a preset), or `path` below it (a plugin or theme directory;
    // create_path makes the missing levels as the site's account).
    const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
    std::string target = site_root;
    const std::string sub(body.get("path"));
    if (!sub.empty()) {
        std::string clean, why;
        if (!archive::clean_path(sub, clean, why)) {
            reply(s, 400, json::Value::object().set("error", "path must be relative, below the site's directory, without '..': " + why));
            done();
            return;
        }
        target += "/" + clean;
    }
    std::string why;
    if (site_root.empty() || !control::safe_path(site_root, why) || !control::safe_path(target, why)) {
        reply(s, 409, json::Value::object().set("error", "the site's directory is not a path an install can use: " + why).set("target", target));
        done();
        return;
    }
    const bool create_path = body["create_path"].boolean();
    const bool dry_run = body["dry_run"].boolean();
    json::Value req = json::Value::object().set("site_root", site_root).set("target", target).set("create_path", create_path).set("dry_run", dry_run)
                          .set("secrets", site_secrets(*site, site_root));
    if (!site->user.empty()) req.set("user", site->user);
    if (!url.empty()) req.set("url", url);
    if (!file.empty()) req.set("upload", file);
    if (!sha.empty()) req.set("sha256", sha);
    if (!body["strip"].is_null()) req.set("strip", body["strip"]);
    if (rails_app(app) && target == site_root) req.set("ruby_check", true);  // the pinned Ruby against the runtime's (next steps)
    if (node_app(app) && target == site_root) req.set("node_check", true);   // engines.node against the runtime's node
    // A Laravel Rust or Go release (docs/design-site-operations.md 28.6): its binary checked and hashed by the installing account.
    if (binary_app(app) && target == site_root) req.set("binary_app", app).set("entry", site->entry);
    // The application itself into a PHP site with its own pool: what the release declares is judged
    // against the site's PHP (docs/design-php-versions.md 7), whose php-fpm the installing side asks.
    if (target == site_root && site->pool.generated && !site->pool.version.empty())
        req.set("php_app", app).set("php_version", site->pool.version).set("ignore_requirements", body["ignore_requirements"].boolean());
    const std::string source = url.empty() ? "upload " + file : url;
    if (!dry_run) audit_peer(s, what, "installing " + source + " into " + target + (create_path ? " (create_path)" : ""));
    const std::vector<std::string> before = dry_run ? std::vector<std::string>{} : validation_errors(*backend_);
    // What the answer's next steps depend on (2026-09-27 Writebook report: a Rails site was
    // told to open a browser, and nothing named the 1 MB body limit before the first upload).
    SiteFacts sf;
    sf.rails_root = rails_app(app) && target == site_root;
    sf.python_root = python_app(app) && target == site_root;
    sf.project = site->project;
    sf.node_root = node_app(app) && target == site_root;
    sf.binary_root = binary_app(app) && target == site_root;
    sf.helper = backend_->provision_available();
    if (approving_) sf.approver = approving_->approver + " (approval " + approving_->id + ")";  // set only around this synchronous call
    if (site->root.size() > site_root.size() && site->root.starts_with(site_root + "/")) sf.served_sub = site->root.substr(site_root.size() + 1);
    sf.entry = site->entry;
    sf.node_dir = runtime_dir(cfg.control, "node");
    if (!site->user.empty() && !cfg.state_dir.empty()) sf.home = cfg.state_dir + "/" + site->user;
    sf.app = app;
    sf.key = site->server_names.front();
    sf.ruby_dir = runtime_dir(cfg.control, "ruby");
    sf.body_step = app == "static" ? std::string() : body_limit_step(*site, cfg);
    // A dry run takes the same walk as the real call (as the same account) and reports
    // the refusal it would meet or the directories it would create; nothing is written.
    backend_->install_async(req, [this, &s, what = std::string(what), target, url, file, source, dry_run, before, sf, done](json::Value r) {
        const bool ok = r["ok"].boolean();
        if (dry_run) {
            if (ok) reply(s, 200, r.set("source", source).set("hint", "nothing was written; the same call without dry_run installs"));
            else reply(s, 409, json::Value::object().set("ok", false).set("dry_run", true).set("error", r.get("error")).set("target", target));
            done();
            return;
        }
        std::string made;
        for (const auto& c : r["created"].items()) made += " created " + std::string(c.get("path")) + " (" + std::string(c.get("owner")) + " " + std::string(c.get("mode")) + ")";
        for (const auto& c : r["secured"].items()) made += " secured " + std::string(c.str()) + " (0600)";
        audit_peer(s, what, ok ? "installed " + std::to_string(static_cast<long>(r["files"].num())) + " files into " + target + " (sha256 " + std::string(r.get("sha256")) + ")" + made
                              : "failed: " + std::string(r.get("error")));
        if (!ok) {
            reply(s, 409, json::Value::object().set("ok", false).set("error", r.get("error")).set("target", target));
        } else if (const json::Value fresh = new_errors(before, validation_errors(*backend_)); !fresh.items().empty()) {
            // The state written passes the writer's own checks but not the whole
            // configuration's: say so instead of ok, with the validator's words.
            audit_peer(s, what, "written, but the configuration no longer validates: " + fresh.dump());
            reply(s, 409, r.set("ok", false).set("written", true).set("error", "the files are installed, but the configuration no longer validates; agensio -t and a restart would refuse it")
                              .set("errors", fresh).set("hint", "fix what the errors name (health lists them with a fix each), then config_validate"));
        } else {
            json::Value warnings = json::Value::array();
            if (!before.empty()) warnings.push("the configuration already failed validation before this call (health lists the findings); the install itself is fine");
            json::Value steps = json::Value::array();
            if (!url.empty()) steps.push("the files came from " + std::string(r.get("url").empty() ? url : std::string(r.get("url"))) + "; sha256 " + std::string(r.get("sha256")));
            const json::Value facts = r["facts"];  // a copy: r.set below may move r's members
            if (sf.binary_root) {
                // A Laravel Rust or Go release (docs/design-site-operations.md 28.6): its binary is the site's approved one, a person
                // having approved the install; then its environment, its migrations and its units.
                if (facts["binary"].is_object() && !sf.approver.empty()) {
                    remember_binary(sf.key, facts["binary"], sf.approver, "site_install");
                    steps.push("the binary " + std::string(facts["binary"].get("path")) + " (" + std::string(facts["binary"].get("machine")) + ", SHA-256 " +
                               std::string(facts["binary"].get("sha256")) + ") is the site's approved one: its tasks run it without asking again; another "
                               "binary in its place waits for a person's approval");
                }
                if (const std::string guess(facts.get("entry_guess")); !guess.empty())
                    steps.push("site_update " + sf.key + " with entry \"" + guess + "\", the release's binary, which the units and tasks run");
                if (facts["binary_candidates"].is_array()) {
                    std::string list;
                    for (const auto& c : facts["binary_candidates"].items()) list += (list.empty() ? "" : ", ") + std::string(c.str());
                    steps.push("the release holds several programs (" + list + "): site_update with entry names the application's binary");
                }
                if (!facts["frontend_built"].boolean())
                    warnings.push("public/build/manifest.json is missing: the frontend was not built (npm run build) before the archive was made, so pages "
                                  "load without their scripts and styles");
                if (sf.app == "laravel-rust" && !facts["views"].boolean())
                    warnings.push("resources/views/ is missing: Laravel Rust reads its views at run time, so every page fails until a release brings it");
                if (facts["dotenv_app_key"].boolean())
                    warnings.push("the archive's .env holds an APP_KEY, perhaps the one of the machine it was built on (the deployment guides ask for a "
                                  "production key of its own): site_env_set with unset and generate [\"APP_KEY\"] writes a new one, which wins over .env; "
                                  "do it before any data is encrypted, since a new key makes the old ciphertext unreadable");
                steps.push("site_env_set with set: {\"DATABASE_URL\": ...} for the application's database; then site_task migrate_force");
                steps.push("the application must trust 127.0.0.1 as its proxy (trust_proxies in src/app.rs, Proxies in bootstrap/app.go) and APP_URL is "
                           "the site's https:// name (the unit sets it from the site's names)");
                steps.push("then the units (the server's, and the queue worker's and the scheduler's with queue_worker and scheduler): " +
                           control::units_install_step(sf.key, sf.helper));
            } else if (sf.rails_root) {
                if (const std::string pin(facts.get("ruby_version")); !pin.empty()) {
                    const std::string have(facts.get("runtime_ruby"));
                    // Bundler reads `ruby file: ".ruby-version"` as exact; a pin of fewer parts
                    // ("3.4") is matched by any release of it.
                    const bool same = !have.empty() && (have == pin || have.starts_with(pin + "."));
                    if (same)
                        steps.push("the application pins Ruby " + pin + " (.ruby-version), and the Ruby of [control] runtimes (" + sf.ruby_dir + ") is " + have + ": they match");
                    else if (!have.empty())
                        steps.push("the application pins Ruby " + pin + " (.ruby-version), but the Ruby of [control] runtimes (" + sf.ruby_dir + ") is " + have +
                                   ": bundle_install refuses until root installs " + pin + " under /opt and points runtimes.ruby at its bin directory "
                                   "(docs/configuration.md 15, a Ruby for one application; agensio reload applies it)");
                    else
                        steps.push("the application pins Ruby " + pin + " (.ruby-version); the Ruby of [control] runtimes (" + sf.ruby_dir + ") could not be asked for its version (" +
                                   std::string(facts.get("runtime_ruby_error").empty() ? "the interpreter rule refused it: site_tasks_list says why" : facts.get("runtime_ruby_error")) +
                                   "); when it is another version bundle_install refuses (docs/configuration.md 15)");
                }
                // Redmine and every archive that ships database.yml.example: the database first
                // (2026-09-27 Redmine report: bundle_install then had no driver, db_prepare failed).
                const bool no_db = !facts["database_yml"].boolean();
                const std::string db = no_db ? "site_env_set with set: {\"DATABASE_URL\": \"sqlite3:db/production.sqlite3\"} (or postgresql://USER:PASSWORD@HOST/NAME), "
                                               "site_task database_config, " : "";
                const std::string unit = "then the application server: " + control::units_install_step(sf.key, sf.helper);
                if (sf.app == "redmine")
                    steps.push(db + "site_task gemfile_local, bundle_install, db_migrate, load_default_data with params {\"lang\": \"en\"}, assets_precompile; " + unit);
                else
                    steps.push(db + "site_task bundle_install, then db_prepare and assets_precompile; " + unit);
            } else if (sf.python_root && facts["manage_py"].boolean()) {
                // A Django project from an archive: its packages, its settings and its admin through
                // the preset's tasks; the project's package must be what the site names.
                steps.push("site_task venv_create, pip_install_requirements" + std::string(facts["requirements_txt"].boolean() ? "" : " (the archive has no requirements.txt: "
                           "it must bring one, or pip_install gives the packages it needs)") + ", pip_install with packages \"gunicorn\" (the user confirms it), "
                           "django_settings, migrate, collectstatic; "
                           "site_env_set with generate: [\"DJANGO_SUPERUSER_PASSWORD\"] and site_task createsuperuser for the first admin; then the "
                           "application server: " + control::units_install_step(sf.key, sf.helper));
                bool found = false;
                std::string names;
                for (const auto& p : facts["wsgi_packages"].items()) {
                    found = found || p.str() == sf.project;
                    names += (names.empty() ? "" : ", ") + std::string(p.str());
                }
                if (!found)
                    warnings.push("the site's project is " + sf.project + ", but " +
                                  (names.empty() ? std::string("no top-level directory of the archive holds wsgi.py") : "the archive's package with wsgi.py is " + names) +
                                  ": site_update with project " + (names.empty() ? std::string("NAME") : names.substr(0, names.find(','))) +
                                  " before django_settings, or the tasks and the unit load a package that does not exist");
            } else if (sf.python_root) {
                steps.push("the archive holds no manage.py at its top: a Django project's directory is the site's root (strip or path place it there)");
            } else if (sf.node_root && facts["package_json"].boolean()) {
                // A Node application from an archive (2026-09-28, the Uptime Kuma report: the answer
                // said to open a browser while nothing ran).
                const bool kuma = facts.get("package_name") == "uptime-kuma";
                if (const std::string want(facts.get("engines_node")), have(facts.get("runtime_node")); !want.empty() && !have.empty()) {
                    const json::Value& m = facts["engines_match"];
                    steps.push("the application asks for node " + want + " (package.json engines) and the node of [control] runtimes (" + sf.node_dir + ") is " + have +
                               (m.is_null() ? std::string(": that range is not one agensio reads, so check it by hand")
                                : m.boolean() ? std::string(": they match")
                                              : std::string(": they do not match, and npm_ci or the application may refuse; root installs a Node that fits (under /opt) "
                                                            "and points runtimes.node at its bin directory (docs/configuration.md 4f), then agensio reload")));
                } else if (!want.empty() && !facts.get("runtime_node_error").empty()) {
                    steps.push("the application asks for node " + want + "; the node of [control] runtimes could not be asked for its version (" +
                               std::string(facts.get("runtime_node_error")) + "): site_tasks_list shows whether it is installed");
                }
                std::string scripts;
                for (const auto& n : facts["scripts"].items()) scripts += (scripts.empty() ? "" : ", ") + std::string(n.str());
                steps.push("site_task npm_ci (the dependencies its package-lock.json pins), then " +
                           (kuma ? std::string("npm_run with params {\"script\": \"download-dist\"} (Uptime Kuma's prebuilt frontend, from its GitHub release)")
                                 : "the post-install steps the application documents, through npm_run with the script's name" +
                                       (scripts.empty() ? std::string() : " (its scripts: " + scripts + ")")));
                if (kuma && !sf.home.empty())
                    steps.push("site_env_set with set: {\"DATA_DIR\": \"" + sf.home + "/data/\", \"UPTIME_KUMA_DB_TYPE\": \"sqlite\"}: DATA_DIR keeps kuma.db, "
                               "which holds the credentials of every monitored service, out of the project, in the site account's own home (Kuma "
                               "makes the directory); the database type skips Kuma's database page, which the first visitor would otherwise answer");
                const std::string guess(facts.get("entry_guess"));
                if (!guess.empty() && guess != sf.entry)
                    steps.push("site_update with entry \"" + guess + "\": the file node runs (package.json's start script names it)");
                else if (guess.empty() && sf.entry.empty())
                    steps.push("site_update with entry: the file node runs, relative to the project (package.json names none in its start script or main)");
                steps.push("then the application server: " + control::units_install_step(sf.key, sf.helper));
                if (kuma)
                    steps.push("Uptime Kuma creates its admin account in the browser on the first visit: whoever opens the site first becomes its "
                               "admin, so the user opens https://" + sf.key + "/ right after the service starts");
                if (!facts["lockfile"].boolean())
                    warnings.push("the archive has no package-lock.json: npm_ci installs only what a lockfile pins, and the application's release should carry one");
            } else if (sf.node_root) {
                steps.push("the archive holds no package.json at its top: a Node application's directory is the site's root (strip or path place it there)");
            } else {
                steps.push("open the site in a browser to finish the application's own setup (database, admin account)");
            }
            // The failure tier of fail2ban (docs/configuration.md 18): what the user does in the
            // application so that failed logins are counted, never done by agensio (the owner's
            // rule: it suggests, its own work ends at its files).
            if (const SiteConfig* fsite = control::find_site(backend_->running(), sf.key))
                for (const auto& step : control::failure_tier_steps(sf.app, fsite->root, fsite->user.empty() ? sf.key : std::string())) steps.push(step);
            // The directories the application's own .htaccess files deny, as the matching rule
            // (2026-10-01): under the served root only, the project directory's subdirectory
            // of a Laravel or Drupal root stripped.
            if ((php_app(sf.app) || sf.app == "static") && !facts["htaccess_denied"].items().empty()) {
                std::string list;
                for (const auto& d : facts["htaccess_denied"].items()) {
                    std::string rel(d.str());
                    if (sf.served_sub.empty() || rel.starts_with(sf.served_sub + "/")) {
                        if (!sf.served_sub.empty()) rel.erase(0, sf.served_sub.size() + 1);
                        list += (list.empty() ? "" : ", ") + std::string("\"/") + rel + "/\"";
                    }
                }
                if (!list.empty()) {
                    // First of the steps (2026-10-02 report): the site is exposed until the rule runs.
                    json::Value first = json::Value::array().push(
                        "first, before the site is opened: the application's own .htaccess files deny " + list +
                        " to the web (Apache's rule; agensio never reads .htaccess when serving): site_update with rules: {\"refuse\": [" + list +
                        "]} denies them here, and rules.entry_points names the only .php files that run when its documentation lists them");
                    for (const auto& x : steps.items()) first.push(x);
                    steps = std::move(first);
                }
            }
            if (!sf.body_step.empty()) steps.push(sf.body_step);
            if (!file.empty()) steps.push("the upload " + file + " is still stored; delete it with uploads delete " + file + " when no longer needed");
            r.set("next_steps", steps);
            if (sf.app == "proxy" && facts["package_json"].boolean() && !facts["gemfile"].boolean())
                warnings.push("this is a Node application (package.json): site_update with app \"node\" gives the site npm_ci, npm_run and a unit that runs it; "
                              "app = \"proxy\" only forwards to an application that something else runs");
            if (sf.app == "rails" && facts["redmine"].boolean())  // the archive is Redmine: its preset has the tasks it needs
                warnings.push("this is Redmine (lib/redmine/version.rb): site_update with app \"redmine\" gives the site its tasks (gemfile_local for Puma, "
                              "load_default_data, plugins_migrate) and its credential files");
            // An application that came without Rails credentials reads SECRET_KEY_BASE from its
            // environment (every ONCE application, every Kamal deployment): a fresh install
            // gets one, once. Never for an application with credentials, whose own secret an
            // environment value would override, signing its users out.
            // A Django project's secret key likewise: agensio_settings.py reads DJANGO_SECRET_KEY.
            const bool rails_secret = sf.rails_root && facts["gemfile"].boolean() && !facts["credentials"].boolean();
            const bool django_secret = sf.python_root && facts["manage_py"].boolean();
            // A Laravel Rust or Go release without its own key gets a production one (its guides: never the build machine's).
            const bool laravel_key = sf.binary_root && facts["binary"].is_object() && !facts["dotenv_app_key"].boolean();
            if (rails_secret || django_secret || laravel_key) {
                const std::string name = rails_secret ? "SECRET_KEY_BASE" : django_secret ? "DJANGO_SECRET_KEY" : "APP_KEY";
                const std::string before_task = rails_secret ? "db_prepare" : django_secret ? "django_settings" : "migrate_force";
                const std::string why = rails_secret    ? "the application came without Rails credentials, so it reads its secret from the environment"
                                        : django_secret ? "agensio_settings.py (django_settings) reads the project's secret key from there"
                                                        : "the release brings no APP_KEY, and the application encrypts its cookies with it (Laravel's form, base64: and 32 "
                                                          "random bytes); the units and tasks read it from there";
                const json::Value change = json::Value::object().set("op", "env_write").set("site", sf.key).set("app", sf.app).set("generate", json::Value::array().push(name));
                backend_->env_async(change, [this, &s, what, r, warnings, name, before_task, why, done](json::Value e) mutable {
                    json::Value made = json::Value::array();
                    if (!e["ok"].boolean()) {
                        warnings.push(name + " could not be written into the site's environment (" + std::string(e.get("error")) +
                                      "); run site_env_set with generate: [\"" + name + "\"] before " + before_task);
                    } else if (!e["generated"].items().empty()) {
                        made.push(name + " generated into " + std::string(e.get("file")) + ": " + why + "; the tasks and its service read that file");
                        audit_peer(s, what, "generated " + name + " into " + std::string(e.get("file")));
                    } else {
                        made.push(name + " was already in the site's environment (" + std::string(e.get("file")) + "); kept");
                    }
                    r.set("done", made);
                    if (!warnings.items().empty()) r.set("warnings", warnings);
                    reply(s, 201, r);
                    done();
                });
                return;
            }
            if (!warnings.items().empty()) r.set("warnings", warnings);
            reply(s, 201, r);
        }
        done();
    });
}

bool ControlHandler::site_create(Stream& s, WorkerState& ws, const json::Value& body, std::string_view what, std::function<void()> finish) {
    const Config& cfg = backend_->running();
    control::SiteSpec spec;
    std::string error;
    control::ApplyContext actx;
    actx.now = std::time(nullptr);
    const auto needs = control::apply_request(body, cfg, spec, error, actx);
    const unsigned assigned_port = actx.assigned_port;  // [control] app_ports gave the application its port (design 28.11)
    if (!error.empty()) {
        reply(s, 400, json::Value::object().set("error", error));
        return false;
    }
    if (!needs.empty()) {
        reply(s, 422, json::Value::object().set("error", "decisions needed")
                          .set("hint", "ask the user each question, then send the command again with every field")
                          .set("needs", decisions_json(needs)).set("spec", spec.to_json()));
        return false;
    }
    if (!control::sites_dir_included(cfg)) {
        reply(s, 409, json::Value::object().set("error", "the main configuration does not include sites.d")
                          .set("fix", "add include = [\"sites.d/*.toml\"] at the top of " + cfg.config_path.string() + " and reload"));
        return false;
    }
    if (control::find_site(cfg, spec.domain)) {
        reply(s, 409, json::Value::object().set("error", "a site already serves " + spec.domain).set("hint", "use site-update"));
        return false;
    }
    // A file of this name that is not served, disabled or set aside, is somebody's site: never written over (0.1.0-alpha.176).
    for (const std::string there : {control::site_file(cfg, spec.domain).string() + ".disabled", control::site_file(cfg, spec.domain).string()}) {
        std::error_code none;
        if (!std::filesystem::exists(std::filesystem::symlink_status(there, none))) continue;
        reply(s, 409, json::Value::object().set("error", "a site of this name is there already, and not served: " + there)
                          .set("hint", there.ends_with(".disabled") ? "site_enable serves it again; site_delete removes it, and then this name is free"
                                                                    : "health_check says why it is not served (site_file_held_back); site_update writes a managed one again; "
                                                                      "site_delete removes it, and then this name is free"));
        return false;
    }
    // A password rule comes after the site's first user (2026-10-09): the users file is the site's,
    // and an old one left under the name must not come into force unseen.
    if (spec.rules.is_object() && !spec.rules["auth"].items().empty()) {
        reply(s, 400, json::Value::object().set("error", "rules.auth on a new site: a site gets its password rule after its first user")
                          .set("next_steps", json::Value::array().push("site_create without rules.auth").push("site_auth_user_set " + spec.domain + " USER with generate: true")
                                                 .push("site_update " + spec.domain + " with rules.auth")));
        return false;
    }
    control::SiteChangeFacts facts;
    facts.port_assigned = assigned_port != 0;
    // Whether a new site would serve, or run, files already there: one read of the root.
    if (php_app(spec.app) || spec.app == "static" || service_app(spec.app)) facts.root = control::root_state(spec.root);
    if (const auto answered = gate(s, ws, "/v1/sites", "", body, control::site_approval_reasons(nullptr, spec, cfg, facts), finish)) return *answered;
    if (!body["dry_run"].boolean() && busy(s)) return false;
    // Every problem at once, so the caller fixes all of them and retries once.
    auto problems = control::preflight(spec, cfg, backend_->privileged());
    const bool dry_run = body["dry_run"].boolean();
    const auto file = control::site_file(cfg, spec.domain);
    const std::string rendered = control::render_site(spec, now_stamp());
    // Loaded as the reload would load it, as an update's dry run is (before 0.1.0-alpha.176 a new site's answered ok for a
    // file the reload then refused).
    if (dry_run)
        if (const std::string why = refused_after(problems, cfg, file, rendered, spec.root, nullptr); !why.empty())
            problems.push_back({"load_refused", "the reload would refuse the file this change writes, so the site would not be created: " + why, "", true, json::Value()});
    bool blocking = false;
    for (const auto& p : problems) blocking = blocking || p.blocks;
    // With the provisioning helper, the blocking problems that have a fix are done here and
    // now instead of handed back as commands; what the helper refuses comes back as such.
    json::Value done = json::Value::array();
    std::vector<control::Problem> remaining;
    if (!dry_run && blocking && backend_->provision_available()) {
        for (const auto& p : problems) {
            if (!p.blocks || p.fix.is_null()) {
                remaining.push_back(p);
                continue;
            }
            const json::Value r = backend_->provision(p.fix);
            if (r["ok"].boolean()) {
                done.push(p.code + ": " + std::string(p.fix.get("op")) + (p.fix.get("name").empty() ? "" : " " + std::string(p.fix.get("name"))) +
                          (p.fix.get("dir").empty() ? "" : " " + std::string(p.fix.get("dir"))));
                audit_peer(s, what, "provisioned " + p.code + " " + p.fix.dump());
            } else {
                control::Problem left = p;
                left.detail += " (the helper refused: " + std::string(r.get("error")) + ")";
                remaining.push_back(left);
                audit_peer(s, what, "helper refused " + p.fix.dump() + ": " + std::string(r.get("error")));
            }
        }
        blocking = false;
        for (const auto& p : remaining) blocking = blocking || p.blocks;
    } else {
        remaining = problems;
    }
    // A listener without a catch-all answers 421 to any other Host: say so once, here.
    json::Value warnings = json::Value::array();
    // The preset against the files already there (control::preset_fit, as health judges it): Laravel serves its
    // public/ and app = "php" its served_dir; Drupal's web/ is taken for a Drupal project alone.
    if (!spec.root.empty()) {
        const std::string detected = control::detect_app(spec.root);
        const control::PresetFit fit = control::preset_fit(control::application(spec), detected, spec.app != "laravel" && spec.served_dir.empty());
        if (!fit.level.empty())
            warnings.push("the files under " + spec.root + " look like " + detected + " (" + control::detect_app_marker(detected) + "), not " + control::application(spec) + ": " +
                          fit.reason + " (health reports it as preset_mismatch); use app: " + detected);
    }
    // Each address the site listens on, the server's when it names none (the spec's "" printed "requests to  with",
    // once per field: the alpha.132 report, S3); a TLS site's plain ones too (http).
    std::vector<std::string> plain;
    bool by_default = false;
    std::vector<std::string> addresses = control::spec_listen(spec, cfg, plain, by_default);
    addresses.insert(addresses.end(), plain.begin(), plain.end());
    for (std::size_t i = 0; i < addresses.size(); ++i) {
        const std::string& address = addresses[i];
        if (address.empty() || std::find(addresses.begin(), addresses.begin() + static_cast<std::ptrdiff_t>(i), address) != addresses.begin() + static_cast<std::ptrdiff_t>(i)) continue;
        if (!control::listener_has_catch_all(cfg, address))
            warnings.push("requests to " + address + " with a Host this site does not list answer 421 Misdirected Request "
                          "(also by IP address); add a site with server_name = [\"*\"] on it for a catch-all");
    }
    // What -t would note about the site's access rules (a site restricted as a whole, an entry
    // that holds a trusted proxy, ...): the agent relays it before the user confirms.
    for (const auto& n : control::access_notices_for(spec, cfg)) warnings.push("access: " + n.text);
    for (const auto& n : control::ending_notices_for(spec)) warnings.push(n.text + "; fix: " + n.fix);
    for (const auto& w : control::certificate_warnings(spec, std::time(nullptr))) warnings.push(w);
    // A compiled site's queue worker and scheduler without its account (the alpha.156 trial's N3): no unit of theirs comes.
    if (const std::string w = control::units_without_account(spec); !w.empty()) warnings.push(w);
#ifdef AGENSIO_HAS_AUTH
    if (const std::string users = authusers::file_of(authusers::dir_of(cfg.config_path), spec.domain); [&] { std::error_code ec; return std::filesystem::exists(users, ec); }())
        warnings.push("auth: " + users + " already exists, a deleted site's password users under this name: site_auth_users lists them, and a password "
                      "rule (rules.auth) would let them in, so remove those who should not (site_auth_user_delete) before adding one");
#endif
    if (dry_run) {
        json::Value r = json::Value::object().set("ok", !blocking).set("dry_run", true).set("file", file.string())
                            .set("would_write", rendered).set("problems", problems_json(problems))
                            .set("run_as_root", commands_of(problems, false)).set("spec", spec.to_json())
                            .set("next_steps", strings(control::next_steps(spec, cfg, backend_->provision_available()))).set("warnings", warnings);
        if (helper_fixes_all(problems, backend_->provision_available())) r.set("helper_fixes", true);
        reply(s, 200, r);
        return false;
    }
    if (blocking) {
        reply(s, 409, json::Value::object().set("error", "prerequisites missing").set("waiting", true)
                          .set("hint", "show every command to the user to run as root, then send the same command again")
                          .set("problems", problems_json(remaining)).set("run_as_root", commands_of(remaining, true))
                          .set("done", done).set("spec", spec.to_json()));
        return false;
    }
    const auto change = std::make_shared<control::SiteFileChange>();
    if (!change->create(file, rendered, error)) {
        audit_peer(s, what, error);
        reply(s, 500, json::Value::object().set("error", error));
        return false;
    }
    // The reload with the PHP pools around it (docs/design-php-versions.md 6.1): the new site's pool is up
    // before agensio sends it requests; the answer waits when the caller can.
    auto after = [this, &s, change, file, what = std::string(what), done, spec, warnings, finish, assigned_port](ReloadOutcome o) mutable {
        if (!o.ok) {  // refused too when the new file would be set aside, or its pool could not come up
            const std::string left = change->undo();
            audit_peer(s, what, "refused: " + o.error + (left.empty() ? "" : "; " + left));
            reply(s, 409, refused_reload("the new site did not validate; " + (left.empty() ? "file removed" : left), o));
            if (finish) finish();
            return;
        }
        audit_peer(s, what, "created " + file.string());
        done.push("site file " + file.string() + " written, agensio reloaded");
        // The rest of the root work, when the helper is there: the site's log to its group. The php-fpm
        // pool came with the reload. next_steps then holds only what remains.
        const Config& cfg = backend_->running();
        std::vector<std::string> steps = control::next_steps(spec, cfg, backend_->provision_available());
        if (backend_->provision_available() && !spec.user.empty() && !spec.access_log.empty()) {
            const std::string group = spec.group.empty() ? spec.user : spec.group;
            const json::Value r = backend_->provision(json::Value::object().set("op", "log_own").set("file", spec.access_log).set("group", group));
            // What is claimed under done was seen on disk, not inferred from the helper's reply.
            const HostFacts facts = system_facts();
            FileFacts f;
            unsigned gid = 0;
            const bool handed = r["ok"].boolean() && facts.stat(spec.access_log, f) && facts.group(group, gid) && f.gid == gid && (f.mode & 0040);
            if (handed) done.push("log " + spec.access_log + " readable by " + spec.user + " (group " + group + ", 0640)");
            else warnings.push("the site's log " + spec.access_log + " is not readable by " + spec.user + (r["ok"].boolean() ? "" : " (the helper refused: " + std::string(r.get("error")) + ")") +
                               "; a restart gives it to group " + group + " when it is a file of agensio's own");
        }
        pool_report(s, o, spec.domain, what, done, steps);
        for (const auto& p : protection_steps()) steps.push_back(p);
        for (const auto& w : o.warnings) warnings.push(w);  // what the preflight said (design 7: a new site is told, never refused)
        if (assigned_port)
            done.push("the application's port " + std::to_string(assigned_port) + " assigned from [control] app_ports: upstream " + spec.upstream +
                      ", which the site's unit binds (SERVER_PORT, PORT or the server's own flag)");
        json::Value answer = json::Value::object().set("ok", true).set("file", file.string()).set("spec", spec.to_json())
                                 .set("done", done).set("next_steps", strings(steps)).set("warnings", warnings);
        add_redirect_notes(answer, backend_->running(), spec.domain);
        reply(s, 201, answer);
        if (finish) finish();
    };
    reload_then(file.string(), ReloadOptions{body["cut_requests"].boolean(), body["ignore_requirements"].boolean()}, static_cast<bool>(finish), std::move(after));
    return static_cast<bool>(finish);
}

// A change that cannot have its reload is refused before anything of it is done.
bool ControlHandler::busy(Stream& s) {
    if (!backend_->reloading()) return false;
    reply(s, 409, json::Value::object().set("error", "another change is just being put in force: nothing was done, try again in a moment"));
    return true;
}

void ControlHandler::reload_then(std::string must_load, ReloadOptions opts, bool can_wait, std::function<void(ReloadOutcome)> then) {
    if (can_wait) {
        backend_->reload_async(std::move(must_load), opts, std::move(then));
        return;
    }
    ReloadOutcome o;  // nobody to wait for the answer: no connection of the socket comes this way
    o.error = "a reload needs a caller that waits for its end";
    then(std::move(o));
}

json::Value ControlHandler::refused_reload(std::string_view message, const ReloadOutcome& o) {
    json::Value v = json::Value::object().set("error", std::string(message)).set("detail", o.error);
    if (!o.refusal.is_null()) {
        v.set("problems", o.refusal["problems"]).set("run_as_root", o.refusal["run_as_root"]).set("waiting", !o.refusal["run_as_root"].items().empty());
        std::string hint;
        if (o.refusal["cut_requests"].boolean())
            hint = "a php-fpm reload without process_control_timeout cuts the PHP requests in flight on every site of that version: the line in the "
                   "problem makes it graceful (root's); cut_requests: true goes ahead and cuts them";
        if (o.refusal["ignore_requirements"].boolean())
            hint += std::string(hint.empty() ? "" : "; ") + "the application's requirements are not met by that version: choose one php_versions lists that meets "
                    "them, or have root install what is missing; ignore_requirements: true goes ahead anyway, once the user agreed";
        if (!hint.empty()) v.set("hint", hint);
    }
    if (!o.pools.is_null()) v.set("pools", o.pools);
    return v;
}

void ControlHandler::pool_report(Stream& s, const ReloadOutcome& o, std::string_view site, std::string_view what, json::Value& done, std::vector<std::string>& steps) {
    const json::Value& up = o.pools["up"];
    const json::Value& full = o.pools["full"];
    if (up.is_null() && full.is_null()) return;  // no helper: next_steps name agensio pools and the reload
    auto text = [](const json::Value& r) {
        std::string t(r.get("output"));
        while (!t.empty() && (t.back() == '\n' || t.back() == ' ')) t.pop_back();
        for (auto& c : t)
            if (c == '\n') c = ';';
        return t;
    };
    // The site's own pool, as the reloaded configuration names it (a pool per site, with its version).
    const SiteConfig* now = site.empty() ? nullptr : control::find_site(backend_->running(), site);
    const std::string pool = now && now->pool.generated ? "php-fpm pool " + now->pool.name + (now->pool.version.empty() ? "" : " (PHP " + now->pool.version + ")")
                                                        : std::string("php-fpm pools");
    char secs[32];
    if (!up.is_null()) {
        std::snprintf(secs, sizeof secs, "%.1f", up["seconds"].num());
        done.push(pool + " up before agensio switched (" + secs + " s): " + text(up));
    }
    bool applied = !up.is_null();
    if (!full.is_null()) {
        if (!full["ok"].boolean()) {
            steps.insert(steps.begin(), "# the helper could not apply the pools after the switch (" + std::string(full.get("error")) + "); run: agensio pools");
        } else {
            applied = true;
            const std::string t = text(full);
            std::snprintf(secs, sizeof secs, "%.1f", full["seconds"].num());
            if (t.find("pools up to date") == std::string::npos)
                done.push(pool + (up.is_null() ? std::string(" (") : std::string(", after the switch (")) + secs + " s): " + t);
        }
    }
    audit_peer(s, what, "pools: " + (up.is_null() ? std::string() : "up " + text(up) + "; ") + (full.is_null() ? std::string() : text(full)));
    if (!applied) return;
    std::vector<std::string> rest;
    for (const auto& st : steps)
        if (st != "agensio pools" && !st.starts_with("systemctl reload php") && !st.starts_with("brew services") && !st.starts_with("rc-service php") &&
            !st.starts_with("kill -USR2"))
            rest.push_back(st);
    steps = rest;
}

bool ControlHandler::site_update(Stream& s, WorkerState& ws, std::string_view name, const json::Value& body, std::string_view what,
                                 std::function<void()> finish, bool probed) {
    const Config& cfg = backend_->running();
    const SiteConfig* existing = control::find_site(cfg, name);
    // A managed file the running configuration set aside (an earlier version wrote a form this one
    // refuses, alpha.78): rendered again from its first line like any update, by its domain or alias.
    const std::filesystem::path file = control::managed_file(cfg, name);
    if (file.empty()) {
        // A hand-written file set aside (alpha.80, the alpha.78 report): say so, it is root's to fix.
        if (const Config::HeldBack* h = control::held_back_named(cfg, name)) {
            reply(s, 409, json::Value::object().set("error", "the site's file is set aside and not managed by agensio ctl: fix it by hand (agensio -t names the error), then reload")
                              .set("file", h->file).set("detail", h->error));
            return false;
        }
        reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
        return false;
    }
    control::SiteSpec spec;
    if (!control::read_managed(file, spec)) {
        reply(s, 409, json::Value::object().set("error", "this site is not managed by agensio ctl (hand-written or edited)")
                          .set("file", existing ? existing->source : file.string())  // the file it came from (the main file's site: that file; alpha.121 report)
                          .set("hint", "edit the file by hand and reload; a site the tools manage takes root's extra locations in " +
                                           std::string(kRootAdditionsSuffix) + " beside its file instead (site_show: root_additions), so it stays managed"));
        return false;
    }
    std::string error;
    // The clock, and the longest HSTS the site's application was seen sending since the start (the
    // request path's and the probes' notes; an application may send another on other pages): what the
    // hand-over says, and, where it went out, what a clearing waits for (4.5).
    control::ApplyContext ctx;
    ctx.now = std::time(nullptr);
    std::uint64_t longest = 0;
    for (const auto& n : site_notices().snapshot()) {
        if (n.site != spec.domain || (n.code != "hsts_from_application" && n.code != "hsts_narrows_application")) continue;
        const HstsValue v = parse_hsts(n.subject);
        const std::uint64_t age = v.valid ? v.max_age : 0;
        if (ctx.application_hsts.empty() || age > longest) {
            ctx.application_hsts = n.subject;
            longest = age;
        }
    }
    // Any change of hsts with nothing of the application's seen since the start (the alpha.102 report:
    // after every restart; the alpha.105 report: where its field goes out, no line or "application",
    // nothing watches it): its application is asked for / first, off the workers, so "none" clears an
    // HSTS it sends, "application" says whether it sends one, and a change that ends a period in which
    // its field went out counts that field for a later clearing (docs/redirects.md 4.5).
    if (!probed && finish && existing && ctx.application_hsts.empty() && !body["hsts"].is_null()) {
        if (std::optional<control::CanonicalProbe> probe = control::application_hsts_probe(*existing)) {
            backend_->probe_async({std::move(*probe)}, [this, &s, &ws, name = std::string(name), body, what = std::string(what), finish,
                                                        approved = approving_ ? approving_->id : std::string()] {
                approving_ = approved.empty() ? nullptr : approvals_.find(approved, std::time(nullptr));  // run_approved set it for the call that asked
                const bool later = site_update(s, ws, name, body, what, finish, true);
                approving_ = nullptr;
                if (!later) finish();
            });
            return true;
        }
    }
    const control::SiteSpec before = spec;
    const auto needs = control::apply_request(body, cfg, spec, error, ctx);
    // The check of a copy says in plain words what its answer means (from_preset, control::copy_summary).
    const auto answer = [&](int status, json::Value r, control::CopyCheck check) {
        if (body["dry_run"].boolean() && !body["from_preset"].is_null()) {
            check.served = existing != nullptr;
            if (const auto it = notes_.find(&s); it != notes_.end())
                for (const auto& why : it->second.items()) check.approval.emplace_back(why.str());
            static constexpr std::array<std::string_view, 7> kOfTheCopy{"from_preset", "served_dir", "confirm", "reason", "dry_run", "cut_requests", "ignore_requirements"};
            for (const auto& [field, value] : body.members())
                if (!value.is_null() && std::find(kOfTheCopy.begin(), kOfTheCopy.end(), field) == kOfTheCopy.end()) check.also.push_back(field);
            r.set("summary", control::copy_summary(std::string(body.get("from_preset")), before, spec, check));
        }
        reply(s, status, r);
    };
    if (!error.empty()) {
        control::CopyCheck check;
        check.refused = error;
        answer(400, json::Value::object().set("error", error), std::move(check));
        return false;
    }
    if (!needs.empty()) {
        control::CopyCheck check;
        for (const auto& d : needs) {
            std::string flag = d.field;
            std::replace(flag.begin(), flag.end(), '_', '-');
            check.questions.push_back(d.question + "\n  Answer with --" + flag + " (an agent: " + d.field + ").");
        }
        answer(422, json::Value::object().set("error", "decisions needed").set("needs", decisions_json(needs)).set("spec", spec.to_json()), std::move(check));
        return false;
    }
    json::Value warnings = json::Value::array();
    if (json::Value refusal = auth_users_needed(spec, cfg, backend_->provision_available(), warnings); !refusal.is_null()) {
        control::CopyCheck check;
        check.refused = std::string(refusal.get("error"));
        answer(409, refusal, std::move(check));
        return false;
    }
    control::SiteChangeFacts facts;
    facts.port_assigned = ctx.assigned_port != 0;
    facts.unseen_locations = !existing || !existing->root_additions.empty();
    std::vector<std::string> why = control::site_approval_reasons(&before, spec, cfg, facts);
    if (control::changed_by_hand(file))
        why.push_back("writes the site's file again from its first line: what somebody changed in it by hand since is gone (the lines it takes out are in the difference)");
    // One file static would serve as its source, for whoever approves a PHP site made static (N1); no part of what is approved.
    if (!approving_ && spec.app == "static" && php_app(before.app))
        if (const std::string example = control::php_example(spec.root); !example.empty()) why.push_back("one of those PHP files: " + control::escape_line(example));
    if (const auto answered = gate(s, ws, "/v1/sites/" + std::string(name), "", body, std::move(why), finish)) return *answered;
    if (!body["dry_run"].boolean() && busy(s)) return false;
    auto problems = control::preflight(spec, cfg, backend_->privileged());
    bool blocking = false;
    for (const auto& p : problems) blocking = blocking || p.blocks;
    // What -t would note about the site's access rules, for the agent to relay before the user
    // confirms (alpha.52 report: a whole-site rule's dry run answered warnings: null).
    for (const auto& n : control::access_notices_for(spec, cfg)) warnings.push("access: " + n.text);
    // A compiled site's queue worker and scheduler without its account (the alpha.156 trial's N3: this dry run answered ok and
    // nothing more): no unit of theirs comes, dry run or not.
    if (const std::string w = control::units_without_account(spec); !w.empty()) warnings.push(w);
    for (const auto& w : control::certificate_warnings(spec, std::time(nullptr))) warnings.push(w);
    // The lines of the site its refuse answers 404 for, with root's additions where the site was loaded with them.
    const auto tell_refused = [domain = spec.domain, ruled = control::ending_notices_for(spec)](const Config& loaded, json::Value& list) {
        const SiteConfig* site = control::find_site(loaded, domain);
        for (const auto& n : site ? ending_notices(*site) : ruled) list.push(n.text + "; fix: " + n.fix);
    };
    if (body["dry_run"].boolean()) {
        // The file loaded as the reload would load it, with the site's root additions (the alpha.160
        // report's F5: this answered ok for a change the reload refused); a person approving a change is
        // never asked about one that fails, since the queue stores what this answers ok.
        const std::string text = control::render_site(spec, now_stamp());
        Config loaded;
        if (const std::string why = refused_after(problems, cfg, file, text, spec.root, &loaded); !why.empty()) {
            problems.push_back({"load_refused", "the reload would refuse the file this change writes, so the change would be undone: " + why, "", true, json::Value()});
            blocking = true;
        }
        tell_refused(loaded, warnings);
        control::CopyCheck check;
        const bool fixed = helper_fixes_all(problems, backend_->provision_available());
        for (const auto& p : problems)
            if (p.blocks && !fixed) check.refused += (check.refused.empty() ? "" : "\n  ") + p.detail;
        if (!loaded.sites.empty()) check.later = control::new_notices(cfg, loaded, spec.domain);
        json::Value r = json::Value::object().set("ok", !blocking).set("dry_run", true).set("file", file.string())
                            .set("would_write", text).set("problems", problems_json(problems))
                            .set("run_as_root", commands_of(problems, false)).set("spec", spec.to_json()).set("warnings", warnings)
                            .set("hsts_note", ctx.note.empty() ? json::Value() : json::Value(ctx.note));
        // What the load notes of the site, as the change's own answer carries it (the alpha.162 report's
        // F4: a pattern noted header_pattern_plain_name in path_check's preview and after the change, and
        // nothing in this answer, which the user confirms by).
        add_redirect_notes(r, loaded, spec.domain);
        if (fixed) r.set("helper_fixes", true);
        answer(200, std::move(r), std::move(check));
        return false;
    }
    json::Value done = json::Value::array();
    std::vector<control::Problem> remaining;
    if (blocking && backend_->provision_available()) {
        for (const auto& p : problems) {
            if (!p.blocks || p.fix.is_null()) {
                remaining.push_back(p);
                continue;
            }
            const json::Value r = backend_->provision(p.fix);
            if (r["ok"].boolean()) {
                done.push(p.code + ": " + std::string(p.fix.get("op")));
                audit_peer(s, what, "provisioned " + p.code + " " + p.fix.dump());
            } else {
                control::Problem left = p;
                left.detail += " (the helper refused: " + std::string(r.get("error")) + ")";
                remaining.push_back(left);
            }
        }
        blocking = false;
        for (const auto& p : remaining) blocking = blocking || p.blocks;
    } else {
        remaining = problems;
    }
    if (blocking) {
        reply(s, 409, json::Value::object().set("error", "prerequisites missing").set("waiting", true)
                          .set("problems", problems_json(remaining)).set("run_as_root", commands_of(remaining, true)).set("done", done));
        return false;
    }
    const auto change = std::make_shared<control::SiteFileChange>();
    if (!change->replace(file, control::render_site(spec, now_stamp()), error)) {
        audit_peer(s, what, error);
        reply(s, 500, json::Value::object().set("error", error));
        return false;
    }
    // The reload with the PHP pools around it (docs/design-php-versions.md 6.1): a site moving to another
    // version comes up there before agensio sends it there; the answer waits when the caller can.
    auto after = [this, &s, change, file, what = std::string(what), done, held_now = !existing, spec, warnings, tell_refused, note = ctx.note, finish](ReloadOutcome o) {
        if (!o.ok) {  // refused too when the changed file would be set aside, or a new pool could not come up
            const std::string left = change->undo();
            audit_peer(s, what, "refused: " + o.error + (left.empty() ? "" : "; " + left));
            reply(s, 409, refused_reload("the change did not validate; " + (left.empty() ? "previous file restored" : left), o));
            if (finish) finish();
            return;
        }
        audit_peer(s, what, "updated " + file.string());
        json::Value done_now = done;
        if (held_now) done_now.push("the site's file was set aside; rendered again from its first line with this version");
        done_now.push("site file " + file.string() + " written, agensio reloaded");
        std::vector<std::string> steps = control::next_steps(spec, backend_->running(), backend_->provision_available());
        pool_report(s, o, spec.domain, what, done_now, steps);
        for (const auto& p : protection_steps()) steps.push_back(p);
        json::Value all_warnings = warnings;
        tell_refused(backend_->running(), all_warnings);
        for (const auto& w : o.warnings) all_warnings.push(w);  // what the preflight said and nothing refused
        json::Value answer = json::Value::object().set("ok", true).set("file", file.string()).set("spec", spec.to_json())
                                 .set("done", done_now).set("next_steps", strings(steps)).set("warnings", all_warnings);
        if (!note.empty()) answer.set("hsts_note", note);  // what the change did to the HSTS browsers hold (4.5)
        add_redirect_notes(answer, backend_->running(), spec.domain);
        reply(s, 200, answer);
        if (finish) finish();
    };
    reload_then(file.string(), ReloadOptions{body["cut_requests"].boolean(), body["ignore_requirements"].boolean()}, static_cast<bool>(finish), std::move(after));
    return static_cast<bool>(finish);
}

bool ControlHandler::site_toggle(Stream& s, std::string_view name, std::string_view action_view, std::string_view what_view, std::function<void()> finish) {
    const std::string action(action_view), what(what_view);
    const Config& cfg = backend_->running();
    // An application site's environment file, named in a delete's answer; the path is taken
    // now, as the reload below replaces the configuration `cfg` refers to.
    std::optional<std::string> env_file;
    int env_state = -1;
    std::vector<std::string> env_exposed;
    if (const SiteConfig* site = control::find_site(cfg, name); action == "delete" && site && proxy_app(site->app) && appenv::valid_site(site->server_names.front())) {
        env_file = appenv::dir_of(cfg.config_path) + "/" + site->server_names.front() + ".env";
        env_state = backend_->env_file_state(site->server_names.front(), env_exposed);  // asked while the site is still on disk
    }
    const std::filesystem::path file = control::site_file(cfg, name);
    const std::filesystem::path disabled = file.string() + ".disabled";
    // Root's additions to a site are no site: before 0.1.0-alpha.176 `site-disable example.com.root` renamed them away.
    const auto among = [&](const std::vector<std::string>& files) { return std::find(files.begin(), files.end(), file.string()) != files.end(); };
    if (name.ends_with(".root") || std::any_of(cfg.sites.begin(), cfg.sites.end(), [&](const SiteConfig& x) { return among(x.root_additions); }) ||
        std::any_of(cfg.orphan_additions.begin(), cfg.orphan_additions.end(), [&](const auto& x) { return x.file == file.string(); })) {
        reply(s, 404, json::Value::object().set("error", file.string() + " would be root's additions to a site, not a site: only root changes those (docs/configuration.md 15)"));
        return false;
    }
    std::error_code ec;
    std::string error;
    // Root's additions to the site (design section 20) go aside with the site file on a plain
    // delete, each as <file>.bak beside the site file's .bak: the loader ignores .bak files, so
    // no orphan warning follows, and a rename keeps the file root's. The running site names
    // the files the loader merged; the canonical name covers a site deleted while disabled.
    std::vector<std::string> set_aside;
    if (action == "delete") {
        if (const SiteConfig* site = control::find_site(cfg, name))
            for (const auto& f : site->root_additions)
                if (std::filesystem::path(f).parent_path() == file.parent_path() && std::filesystem::exists(f, ec)) set_aside.push_back(f);
        const std::string canonical = (file.parent_path() / (std::string(name) + std::string(kRootAdditionsSuffix))).string();
        if (std::find(set_aside.begin(), set_aside.end(), canonical) == set_aside.end() && std::filesystem::exists(canonical, ec)) set_aside.push_back(canonical);
    }
    const bool served = std::filesystem::exists(file, ec), off = std::filesystem::exists(disabled, ec);
    if (action == "disable" ? !served : action == "enable" ? !off : !served && !off) {
        reply(s, 404, json::Value::object().set("error", action == "disable" ? "no site file " + file.string() : action == "enable" ? "no disabled site file " + disabled.string()
                                                                                                                                  : "no site file for " + std::string(name)));
        return false;
    }
    if (busy(s)) return false;
    // A delete leaves the text as FILE.bak, a disabled site's too; the root and the account are never touched. Of two files
    // of one name, put there by hand, neither is lost: a disabled one stays where it is.
    const auto change = std::make_shared<control::SiteFileChange>();
    bool moved = action == "disable" ? change->move(file, disabled, error) : action == "enable" ? change->move(disabled, file, error)
                                                                                               : change->set_aside(served ? file : disabled, file.string() + ".bak", error);
    for (const auto& f : set_aside) moved = moved && change->set_aside(f, f + ".bak", error);
    if (!moved) {
        if (const std::string left = change->undo(); !left.empty()) error += "; " + left;
        audit_peer(s, what, error);
        reply(s, 409, json::Value::object().set("error", error + ": nothing was changed"));
        return false;
    }
    // An enabled file that would be set aside is refused and disabled again. The reload with the PHP
    // pools around it (docs/design-php-versions.md 6.1): an enabled site's pool is up before it is served,
    // a disabled or deleted one's goes after; the answer waits when the caller can.
    const SiteConfig* deleted = action == "delete" ? control::find_site(cfg, name) : nullptr;
    const std::string deleted_key = deleted ? deleted->server_names.front() : std::string(name);
    auto after = [this, &s, change, file, set_aside, action, what, env_file, env_state, env_exposed, deleted_key, finish](ReloadOutcome o) {
        if (!o.ok) {
            const std::string left = change->undo();
            audit_peer(s, what, "refused: " + o.error + (left.empty() ? "" : "; " + left));
            reply(s, 409, refused_reload("reload refused; " + (left.empty() ? "file restored" : left), o));
            if (finish) finish();
            return;
        }
        // A deleted site's approved binary goes with it (docs/design-site-operations.md 28.10): a site made again asks again.
        if (action == "delete") forget_binary(deleted_key);
        std::string aside_note;
        for (const auto& f : set_aside) aside_note += (aside_note.empty() ? "" : ", ") + f + " -> " + f + ".bak";
        audit_peer(s, what, std::string(action) + " " + file.string() + (aside_note.empty() ? "" : "; root additions set aside: " + aside_note));
        json::Value body = json::Value::object().set("ok", true).set("file", file.string()).set("action", std::string(action));
        if (!set_aside.empty()) {
            std::vector<std::string> baks;
            for (const auto& f : set_aside) baks.push_back(f + ".bak");
            body.set("root_additions_set_aside", strings(baks))
                .set("root_additions_note", "root's additions to the site were renamed .bak beside the site file's .bak, still root's; rename both back to bring the site back with them, or remove them once the site is gone for good");
        }
        // A deleted application site's environment stays, as its files do (2026-09-27 report: it
        // holds secrets and nothing said so). The server cannot look inside root's directory.
        // Named when it exists (the helper says; 2026-09-27 report), said as "if it has one" only
        // when the helper was busy and could not tell, and not at all when there is none.
        if (env_file && env_state != 0) {
            const std::string& env = *env_file;
            body.set("kept", json::Value::array().push("the site's environment " + env + (env_state == 1 ? "" : ", if it has one (the helper was busy and could not tell)") +
                                                        ": its secrets (SECRET_KEY_BASE and the like), kept as the site's directory and account are"))
                .set("run_as_root", json::Value::array().push("rm -f " + shell_word(env)));
            std::string names;
            for (const auto& n : env_exposed) names += (names.empty() ? "" : ", ") + n;
            const bool one = env_exposed.size() == 1;
            body.set("hint", names.empty() ? "run_as_root removes the environment file once the site is gone for good; keep it to bring the site back with the same secrets"
                                           : names + " in it " + (one ? "was" : "were") + " readable by others and never rotated: bringing the site back with this file brings " +
                                                 (one ? "that value" : "those values") + " back, so rotate " + (one ? "it" : "them") +
                                                 " then (site_env_set), or remove the file with run_as_root once the site is gone for good");
            if (!names.empty()) body.set("exposed", strings(env_exposed));
        }
        json::Value pools_done = json::Value::array();
        std::vector<std::string> steps;
        if (const auto u = units_removed_.find(&s); u != units_removed_.end() && !u->second.empty()) pools_done.push(u->second);
        const std::string domain = action == "enable" ? file.stem().string() : std::string();
        pool_report(s, o, domain, what, pools_done, steps);
        for (const auto& p : protection_steps()) steps.push_back(p);
        if (!pools_done.items().empty()) body.set("done", pools_done);
        if (!steps.empty()) body.set("next_steps", strings(steps));
        reply(s, 200, body);
        if (finish) finish();
    };
    reload_then(action == "enable" ? file.string() : std::string{}, ReloadOptions{}, static_cast<bool>(finish), std::move(after));
    return static_cast<bool>(finish);
}

// One of the site's files copied to another path of the same site (F9b): the drop-in
// files applications ship as templates (wp-content/db.php from a plugin's db.copy,
// Drupal's settings.php from default.settings.php). Never across sites, never content
// from the caller, never a directory: the smallest primitive that covers those cases.
void ControlHandler::site_copy(Stream& s, std::string_view name, const json::Value& body, std::string_view what, std::function<void()> done) {
    const Config& cfg = backend_->running();
    const SiteConfig* site = control::find_site(cfg, name);
    if (!site) {
        reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
        done();
        return;
    }
    // Nor a copy in such a site without an account of its own (0.1.0-alpha.156, the owner's decision, as for an install):
    // first, so the approval's dry run meets it and nobody is asked.
    if (const std::string app = site->app.empty() ? "static" : site->app; site->user.empty() && control::account_required(app)) {
        reply(s, 409, json::Value::object().set("ok", false).set("error", control::needs_account_error("a copy in a " + app + " site")));
        done();
        return;
    }
    const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
    std::string from, to, why;
    if (!archive::clean_path(body.get("from"), from, why)) {
        reply(s, 400, json::Value::object().set("error", "from must be a relative path below the site's directory, without '..': " + why));
        done();
        return;
    }
    if (!archive::clean_path(body.get("to"), to, why)) {
        reply(s, 400, json::Value::object().set("error", "to must be a relative path below the site's directory, without '..': " + why));
        done();
        return;
    }
    if (from == to) {
        reply(s, 400, json::Value::object().set("error", "from and to are the same path"));
        done();
        return;
    }
    if (site_root.empty() || !control::safe_path(site_root, why)) {
        reply(s, 409, json::Value::object().set("error", "the site's directory is not a path a copy can use: " + why));
        done();
        return;
    }
    const bool overwrite = body["overwrite"].boolean(), dry_run = body["dry_run"].boolean();
    json::Value req = json::Value::object().set("op", "file_copy").set("site_root", site_root).set("from", from).set("to", to)
                          .set("overwrite", overwrite).set("dry_run", dry_run).set("secrets", site_secrets(*site, site_root));
    if (!site->user.empty()) req.set("user", site->user);
    if (!dry_run) audit_peer(s, what, "copying " + from + " to " + to + " in " + site_root + (overwrite ? " (overwrite)" : ""));
    const std::vector<std::string> before = dry_run ? std::vector<std::string>{} : validation_errors(*backend_);
    backend_->install_async(req, [this, &s, what = std::string(what), dry_run, before, done](json::Value r) {
        const bool ok = r["ok"].boolean();
        if (dry_run) {
            if (ok) reply(s, 200, r.set("hint", "nothing was written; the same call without dry_run copies"));
            else reply(s, 409, json::Value::object().set("ok", false).set("dry_run", true).set("error", r.get("error")));
            done();
            return;
        }
        const bool replaced = !r["replaced"].is_null();
        audit_peer(s, what, ok ? (replaced ? "replaced " : "wrote ") + std::string(r.get("to")) + " from " + std::string(r.get("from")) + " (" + std::string(r.get("as")) + " " + std::string(r.get("mode")) + (r["secured"].boolean() ? ", credentials" : "") + ", " + std::to_string(static_cast<long>(r["bytes"].num())) + " bytes)"
                              : "failed: " + std::string(r.get("error")));
        if (!ok) {
            reply(s, 409, json::Value::object().set("ok", false).set("error", r.get("error")));
        } else if (const json::Value fresh = new_errors(before, validation_errors(*backend_)); !fresh.items().empty()) {
            audit_peer(s, what, "written, but the configuration no longer validates: " + fresh.dump());
            reply(s, 409, r.set("ok", false).set("written", true).set("error", "the file is written, but the configuration no longer validates; agensio -t and a restart would refuse it")
                              .set("errors", fresh).set("hint", "fix what the errors name (health lists them with a fix each), then config_validate"));
        } else {
            if (!before.empty()) r.set("warnings", json::Value::array().push("the configuration already failed validation before this call (health lists the findings); the copy itself is fine"));
            reply(s, replaced ? 200 : 201, r);
        }
        done();
    });
}

// ---- the site's files (F12, docs/design-site-operations.md 3, 27.6) ----

namespace {

// What the site does with a path below its tree, in path_check's words: served as a file of a type,
// RUNS (a script it executes), refused, or not served at all (outside the directory it serves).
std::string path_verdict(const Config& cfg, const SiteConfig& site, const std::string& site_root, const std::string& rel) {
    const std::string abs = site_root + "/" + rel;
    if (site.root.empty() || !provision::under_root(abs, site.root))
        return "not served: " + abs + " is outside the directory the site serves (" + (site.root.empty() ? std::string("none") : site.root) + ")";
    std::string url = abs.substr(site.root.size());
    if (url.empty()) url = "/";
    std::string error;
    const json::Value pc = control::path_check(cfg, site, url, error);
    if (!error.empty()) return "what the site does with " + url + " is not known: " + error;
    const std::string decision(pc.get("decision")), summary(pc.get("summary"));
    if (decision == "runs") return "RUNS: " + summary;
    // A file not there yet (a write creates it): judged by the location that would handle it.
    if (decision == "not_found" && pc["location"].is_object()) {
        const std::string handler(pc["location"].get("handler")), where = " (location " + std::string(pc["location"].get("path")) + ", " + handler + ")";
        if (handler == "fastcgi" || handler == "cgi") return "RUNS: once written, " + url + " runs as a script" + where;
        if (handler == "static") return "served as a file once written" + where;
        return summary.empty() ? decision : summary;
    }
    return summary.empty() ? decision : summary;
}

}  // namespace

std::string ControlHandler::checked_preview(std::string_view path, std::string_view action, const json::Value& body, const json::Value& checked,
                                            std::vector<std::string>& reasons) {
    (void)reasons;
    if (action == "task") {
        std::string t = approval_preview(path, body);
        if (checked["argv"].is_array()) {
            std::string argv;
            for (const auto& a : checked["argv"].items()) argv += (argv.empty() ? "" : " ") + shell_word(a.str());
            // On a line of its own: the task's text ends its line unless pip's warning closes it (until alpha.156 an empty
            // line stood between the task and a binary's run, the alpha.155 trial's N1).
            t += std::string(t.empty() || t.back() == '\n' ? "" : "\n") + "runs: " + argv +
                 (checked.get("as").empty() ? std::string() : " as " + std::string(checked.get("as")));
        }
        return t;
    }
    if (action == "install") {
        const std::string url(body.get("url")), file(body.get("file"));
        std::string t = "install into " + std::string(checked.get("target")) + " as " + std::string(checked.get("as")) + "\nfrom: " +
                        (!url.empty() ? url : !file.empty() ? "the upload " + file : std::string("the preset's official archive")) + "\n";
        if (!body.get("sha256").empty()) t += "sha256 required: " + std::string(body.get("sha256")) + "\n";
        for (const auto& w : checked["would_create"].items()) t += "  creates " + (w.is_string() ? std::string(w.str()) : std::string(w.get("path"))) + "\n";
        if (checked["unwrapped"].is_string()) t += "unwraps " + std::string(checked.get("unwrapped")) + "\n";
        t += "every file of the archive lands below it; a .php among them runs on a PHP site\n";
        std::string_view name = path.substr(std::min<std::size_t>(path.size(), 10));  // /v1/sites/NAME/install
        name = name.substr(0, name.find('/'));
        if (const std::string program = release_binary(name, body); !program.empty())
            t += "its program (" + program + ") becomes the site's approved binary: the site's tasks and units run it as the site's account "
                 "without another code; the install's answer names its SHA-256\n";
        return t;
    }
    if (action == "service" && checked["units"].is_array()) return control::service_preview(checked.get("site"), body.get("action"), checked);
    if (action == "copy") {
        std::string t = "copy " + std::string(checked.get("from")) + "\n  to " + std::string(checked.get("to")) + " as " + std::string(checked.get("as")) + ", mode " + std::string(checked.get("mode")) + "\n";
        if (!checked["would_replace"].is_null()) t += "replaces the file there (" + std::to_string(static_cast<long>(checked["would_replace"]["bytes"].num())) + " bytes)\n";
        return t;
    }
    if (action.empty() || action == "create") {  // a site file: its diff, or the whole new file
        const std::string file(checked.get("file")), after(checked.get("would_write"));
        std::string before;
        read_site_file(file, before);
        std::string t = (before.empty() ? "write " : "change ") + file + "\n";
        for (const auto& w : checked["warnings"].items()) t += "  note: " + std::string(w.is_string() ? w.str() : w.dump()) + "\n";
        return t + control::unified_diff(before, after, 0);
    }
    return "";
}

std::string ControlHandler::release_binary(std::string_view name, const json::Value& body) {
    const SiteConfig* site = backend_ ? control::find_site(backend_->running(), name) : nullptr;
    // Into the site's directory itself, as the install handler sends binary_app (a path below it installs no release).
    if (!site || !binary_app(site->app) || !body.get("path").empty()) return "";
    return control::release_program(site->app, site->entry);
}

bool ControlHandler::secret_file(std::string_view name, std::string_view rel) {
    if (!backend_) return false;
    const SiteConfig* site = control::find_site(backend_->running(), name);
    if (!site) return false;
    std::string clean, why;
    std::string_view r = rel;
    if (r.starts_with("/")) r.remove_prefix(1);
    if (!archive::clean_path(r, clean, why)) return false;
    const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
    std::vector<std::string> secrets;
    const json::Value listed = site_secrets(*site, site_root);
    for (const auto& sec : listed.items()) secrets.push_back(sec.str());
    return files::secret_path(clean, secrets) || key_files_.count(site->server_names.front() + "\n" + clean) > 0;
}

bool ControlHandler::binding_run(const Stream& s) const {
    const auto it = binding_runs_.find(&s);
    return it != binding_runs_.end() && it->second.lock().get() == &s;
}

json::Value ControlHandler::without_digest(const json::Value& r) {
    json::Value out = json::Value::object();
    for (const auto& [k, v] : r.members()) {
        if (k == "sha256") continue;
        if ((k == "current" || k == "replaced") && v.is_object()) {
            json::Value c = json::Value::object();
            for (const auto& [ck, cv] : v.members())
                if (ck != "sha256") c.set(ck, cv);
            out.set(k, std::move(c));
            continue;
        }
        out.set(k, v);
    }
    return out;
}

std::string ControlHandler::file_preview(const SiteConfig& site, const std::string& site_root, const json::Value& body, const json::Value& checked,
                                         std::vector<std::string>& reasons) {
    const Config& cfg = backend_->running();
    const std::string op(body.get("op"));
    std::string rel(body.get("path"));
    if (rel.starts_with("/")) rel.erase(0, 1);
    const std::string abs = site_root + "/" + rel;
    std::string t;
    const auto verdict = [&](const std::string& r) {
        const std::string v = path_verdict(cfg, site, site_root, r);
        if (v.starts_with("RUNS")) reasons.push_back(control::escape_line("the file RUNS on the site, not only served: " + v.substr(6)));
        return v;
    };
    if (op == "write" || op == "edit") {
        const json::Value& cur = checked["current"];
        // A credential file's digests are not shown: with the names and lengths of the diff, they confirm a
        // guessed value offline (the alpha.124 report, problem B).
        const bool secured = checked["secured"].boolean();
        t += (op == "edit" ? "edit " : "write ") + abs +
             (cur["exists"].boolean() ? "  (replaces " + std::to_string(static_cast<long>(cur["bytes"].num())) + " bytes" + (secured ? std::string() : ", sha256 " + std::string(cur.get("sha256"))) + ")"
                                      : "  (a new file)") + "\n";
        t += "what the site does with it: " + verdict(rel) + "\n";
        t += "as " + std::string(checked.get("as")) + ", mode " + std::string(checked.get("mode")) + (secured ? " (a credential file)" : "") +
             ", " + std::to_string(static_cast<long>(checked["bytes"].num())) + " bytes" + (secured ? std::string() : ", sha256 " + std::string(checked.get("sha256"))) + "\n";
        t += std::string(checked.get("diff"));  // made by the dry run (the file callback): the diff, a binary note, or a new file's text
        if (cur["exists"].boolean()) t += "the file there now is kept in the history\n";
    } else if (op == "mkdir") {
        t += "create the directory " + abs + "\n";
        for (const auto& c : checked["would_create"].items()) t += "  new: " + std::string(c.str()) + "\n";
    } else if (op == "move") {
        std::string to(body.get("to"));
        if (to.starts_with("/")) to.erase(0, 1);
        t += "move " + abs + " (a " + std::string(checked.get("kind")) + ") to " + site_root + "/" + to + "\n";
        if (checked["would_replace"].boolean()) t += "the file at the destination is replaced, and kept in the history\n";
        t += "what the site does at the destination: " + verdict(to) + "\n";
    } else if (op == "delete") {
        t += "delete " + abs + ": a " + std::string(checked.get("kind")) + ", " + std::to_string(static_cast<long>(checked["bytes"].num())) + " bytes" +
             (checked.get("kind") == "directory" ? ", " + std::to_string(static_cast<long>(checked["entries"].num())) + " entries" : std::string()) + "\n";
        t += cfg.control.file_history_versions > 0 ? "it goes into the history, kept " + std::to_string(cfg.control.file_history_days) + " days (site_file_restore puts it back)\n"
                                                   : "REMOVED FOR GOOD: [control] file_history keeps no versions on this server\n";
    } else if (op == "restore") {
        t += "put version " + std::string(body.get("version")) + " of " + abs + " back: a " + std::string(checked.get("kind")) + ", " +
             std::to_string(static_cast<long>(checked["bytes"].num())) + " bytes\n";
        if (checked["would_replace"].boolean()) t += "what is there now is kept in the history first\n";
        t += "what the site does with it: " + verdict(rel) + "\n";
    } else if (op == "read") {
        t += "reveal " + abs + " (" + std::to_string(static_cast<long>(checked["size"].num())) + " bytes), a credential or database file, to whoever asked; "
             "once the agent holds it, it can go wherever the agent's other tools can send it\n";
    }
    return t;
}

void ControlHandler::site_files(Stream& s, std::string_view name, const json::Value& args, std::string_view what, std::function<void()> done) {
    const Config& cfg = backend_->running();
    const SiteConfig* site = control::find_site(cfg, name);
    if (!site) {
        reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
        done();
        return;
    }
    const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
    std::string why;
    if (site_root.empty() || !control::safe_path(site_root, why)) {
        reply(s, 409, json::Value::object().set("error", "the site has no directory the file tools can use: " + why));
        done();
        return;
    }
    // Below [control] sites_root, as the helper requires too: the history lives beside the sites there.
    if (const std::string base = provision::sites_root(cfg); !provision::under_root(site_root, base) || site_root == base) {
        reply(s, 409, json::Value::object().set("error", "the site's directory " + site_root + " is not below [control] sites_root (" + base +
                                                             "): the file tools work on sites there, where their history is kept"));
        done();
        return;
    }
    const std::string op(args.get("op"));
    static constexpr std::string_view kOps[] = {"list", "read", "write", "edit", "mkdir", "move", "delete", "history", "restore"};
    if (std::find(std::begin(kOps), std::end(kOps), op) == std::end(kOps)) {
        reply(s, 400, json::Value::object().set("error", "op must be write, edit, mkdir, move, delete, restore or read"));
        done();
        return;
    }
    const bool change = op != "list" && op != "read" && op != "history";
    // Nor a change to the files of such a site without an account of its own (0.1.0-alpha.156, the owner's decision, as
    // for an install); reading them stays. Before the change is judged, so the approval's dry run meets it.
    if (const std::string app = site->app.empty() ? "static" : site->app; change && site->user.empty() && control::account_required(app)) {
        reply(s, 409, json::Value::object().set("ok", false).set("error", control::needs_account_error("a change to a " + app + " site's files")));
        done();
        return;
    }
    json::Value req = json::Value::object().set("op", "file_op").set("action", op).set("site", site->server_names.front()).set("site_root", site_root)
                          .set("secrets", site_secrets(*site, site_root))
                          .set("history", json::Value::object().set("versions", static_cast<double>(cfg.control.file_history_versions))
                                              .set("days", static_cast<double>(cfg.control.file_history_days)));
    if (!site->user.empty()) req.set("user", site->user);
    for (const char* k : {"path", "to", "old", "new", "if_sha256", "version"})
        if (args[k].is_string()) req.set(k, args[k].str());
    for (const char* k : {"overwrite", "executable", "parents", "recursive", "dry_run", "base64"})
        if (!args[k].is_null()) req.set(k, args[k]);
    for (const char* k : {"offset", "tail"})
        if (args[k].type() == json::Value::Type::number) req.set(k, args[k].num());
    if (op == "write") {
        if (args["content"].is_string()) req.set("content", files::base64_encode(args["content"].str()));
        else if (args["content_base64"].is_string()) req.set("content", std::string(args["content_base64"].str()));
        else {
            reply(s, 400, json::Value::object().set("error", "write needs content (UTF-8 text) or content_base64 (any bytes), at most " + std::to_string(files::kContentMax / 1024) + " KB"));
            done();
            return;
        }
    }
    files::Op parsed;
    if (const std::string bad = files::parse(req, parsed); !bad.empty()) {
        reply(s, 400, json::Value::object().set("error", bad));
        done();
        return;
    }
    const bool dry_run = parsed.dry_run;
    std::string new_content;  // a write's bytes, for the dry run's diff
    bool new_is_text = true;
    if (op == "write" && dry_run) {
        if (args["content"].is_string()) new_content = std::string(args["content"].str());
        else if (const auto b = files::base64_decode(args.get("content_base64"))) {
            new_content = *b;
            new_is_text = files::utf8_text(new_content);
        }
    }
    const std::vector<std::string> before = change && !dry_run ? validation_errors(*backend_) : std::vector<std::string>{};
    const bool approved = approving_ != nullptr;  // set only while this request is dispatched, not when the helper answers
    backend_->install_async(req, [this, &s, what = std::string(what), op, change, dry_run, before, rel = parsed.path, to = parsed.to, site_root,
                                  domain = site->server_names.front(), done, new_content, new_is_text, approved](json::Value r) {
        const bool ok = r["ok"].boolean();
        // The answer without the texts whole: current keeps exists, bytes, sha256 and mode.
        auto without_texts = [](const json::Value& in) {
            json::Value slim = json::Value::object();
            for (const auto& [k, v] : in.members()) {
                if (k == "new_text") continue;
                if (k != "current") {
                    slim.set(k, v);
                    continue;
                }
                json::Value c = json::Value::object();
                for (const auto& [ck, cv] : v.members())
                    if (ck != "text") c.set(ck, cv);
                slim.set(k, std::move(c));
            }
            return slim;
        };
        if (ok && r["unchanged"].boolean()) {
            // The file holds this text already (the helper wrote nothing): nothing to approve either
            // (the alpha.121 report: a write of the file's own text waited for a person's code).
            notes_.erase(&s);
            r = std::move(without_texts(r).set("diff", "no change\n"));
        } else if (ok && dry_run && (op == "write" || op == "edit")) {
            // A dry run of a write or an edit answers the change as the person will see it, the diff
            // against the file there (the approval's preview is made from it), never the texts whole: a
            // one-word edit's answer carried the file twice (the alpha.120 report, problem D).
            const json::Value& cur = r["current"];
            const std::string after = op == "edit" ? std::string(r.get("new_text")) : new_content;
            std::string diff;
            if (!new_is_text) diff = "binary content: " + std::to_string(after.size()) + " bytes\n";
            else if (cur["exists"].boolean() && cur["text"].is_string()) diff = control::unified_diff(cur["text"].str(), after, 0);
            else if (cur["exists"].boolean()) diff = "the file there is not shown (binary, or larger than " + std::to_string(files::kContentMax / 1024) + " KB); its new text:\n" + control::unified_diff("", after, 0);
            else diff = control::unified_diff("", after, 0);
            // A credential file's diff shows no value, its context lines included: the preview is kept
            // with the waiting change, which approvals_list hands to any admin client (the Laravel
            // report: DB_PASSWORD stood in the context of a .env edit).
            if (r["secured"].boolean() && new_is_text) {
                const std::string_view before = cur["text"].is_string() ? cur["text"].str() : std::string_view();
                std::vector<std::string> names = control::env_names(before);
                for (auto& n : control::env_names(after))
                    if (std::find(names.begin(), names.end(), n) == names.end()) names.push_back(std::move(n));
                diff = control::mask_credential_diff(diff, control::env_like_text(before) && control::env_like_text(after), names);
            }
            r = std::move(without_texts(r).set("diff", std::move(diff)));
        } else if (ok && (op == "write" || op == "edit")) {
            // The real call answers no text either: the previous file whole came back here, and the answer
            // is kept as the approval's result, which approvals_list hands out (the same report).
            r = without_texts(r);
        }
        // A credential file's answers carry no digest of it, but for the approval's own dry run, whose digest
        // binds the stored change to the file it showed (the alpha.124 report, problem B).
        if (ok && (op == "write" || op == "edit" || op == "delete") && (r["secured"].boolean() || secret_file(domain, rel)) && !binding_run(s)) r = without_digest(r);
        const SiteConfig* now_site = control::find_site(backend_->running(), domain);
        if (ok && now_site && (op == "write" || op == "edit" || op == "restore")) r.set("site_does", path_verdict(backend_->running(), *now_site, site_root, rel));
        if (ok && now_site && op == "move") r.set("site_does", path_verdict(backend_->running(), *now_site, site_root, to));
        if (op == "read" && ok && !dry_run && r["credentials"].boolean() && !approved) {
            // A private key by its first line under a name no rule knew (a deploy key, shared/deploy_key):
            // nothing of it is answered; the path is remembered, so asking again queues the read for a
            // person's approval like a .env's.
            std::string clean, why;
            if (archive::clean_path(rel.starts_with("/") ? std::string_view(rel).substr(1) : std::string_view(rel), clean, why)) key_files_.insert(domain + "\n" + clean);
            audit_peer(s, what, "read withheld: " + std::string(r.get("path")) + " is a private key by its first line");
            reply(s, 409, json::Value::object().set("ok", false).set("credentials", true).set("path", r.get("path"))
                              .set("error", std::string(r.get("path")) + " is a private key (its first line says so): its content is not answered without a person's approval; "
                                            "read it again and the read waits for approval, like a .env's"));
            done();
            return;
        }
        if (op == "read" && ok && r["credentials"].boolean()) audit_peer(s, what, "read " + std::string(r.get("path")) + " (a credential file, " + std::to_string(static_cast<long>(r["size"].num())) + " bytes)");
        if (change && !dry_run) {
            std::string line = ok ? op + " " + std::string(r.get("path").empty() ? r.get("from") : r.get("path")) : "failed: " + std::string(r.get("error"));
            if (ok && !r.get("sha256").empty()) line += " (sha256 " + std::string(r.get("sha256")) + ")";
            if (ok && r["history"].is_object()) line += ", the one before kept as " + std::string(r["history"].get("version"));
            audit_peer(s, what, line);
        }
        if (!ok) {
            reply(s, std::string(r.get("error")).find("does not exist") != std::string::npos ? 404 : 409, json::Value::object().set("ok", false).set("error", r.get("error")));
        } else if (change && !dry_run) {
            if (const json::Value fresh = new_errors(before, validation_errors(*backend_)); !fresh.items().empty())
                reply(s, 409, r.set("ok", false).set("written", true).set("error", "the change is made, but the configuration no longer validates; agensio -t and a restart would refuse it")
                                  .set("errors", fresh).set("hint", "fix what the errors name (health lists them with a fix each), or site_file_restore"));
            else
                reply(s, op == "write" && r["replaced"].is_null() ? 201 : 200, r);
        } else {
            reply(s, 200, r);
        }
        done();
    });
}

// site-task (F13): one named task of the site's preset, run as the site's account in the
// site's directory, through the helper (or as this process's account without one). The
// caller names the task and gives parameters; the command is the table's (services/tasks).
void ControlHandler::site_task(Stream& s, std::string_view name, const json::Value& body, std::string_view what, std::function<void()> done) {
    const Config& cfg = backend_->running();
    auto answer = [&](int status, const json::Value& v) {
        reply(s, status, v);
        done();
    };
    const SiteConfig* site = control::find_site(cfg, name);
    if (!site) return answer(404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
    const std::string app = site->app.empty() ? "static" : site->app;
    if (!tasks::has_tasks(app))
        return answer(422, json::Value::object().set("error", "app = \"" + app + "\" has no tasks").set("app", app)
                               .set("hint", "tasks belong to a preset: app = \"rails\", \"redmine\", \"django\" and \"wagtail\" have them (site_tasks_list shows a site's). "
                                       "agensio runs no other command."));
    const std::string task(body.get("task"));
    const tasks::Row* row = tasks::find(app, task);
    if (!row) {
        json::Value names = json::Value::array();
        for (const auto& n : tasks::names(app)) names.push(n);
        return answer(400, json::Value::object().set("error", task.empty() ? "which task? give task: one of the preset's (tasks)" : "no task '" + task + "' for app = \"" + app + "\"")
                               .set("tasks", std::move(names)));
    }
    const json::Value params = body["params"].is_null() ? json::Value::object() : body["params"];
    if (std::string bad = tasks::check_params(*row, params); !bad.empty()) return answer(400, json::Value::object().set("error", bad).set("task", task));
    // Only ever as the site's own account (security page row 26): a site without one ran its tasks as its directory's owner,
    // the server's account when that owned it, whose files are every site's configuration (the alpha.154 trial found it for
    // the binary's; 0.1.0-alpha.156 for every task, the owner's decision). Refused before anything waits for a code, the
    // scheduler's runs too; the helper refuses it again from the file on disk.
    if (site->user.empty())
        return answer(409, json::Value::object().set("ok", false).set("task", task).set("error", control::needs_account_error("a site's task")));
    const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
    std::string why;
    if (site_root.empty() || !control::safe_path(site_root, why))
        return answer(409, json::Value::object().set("error", "the site has no directory a task can run in" + (why.empty() ? std::string() : ": " + why))
                               .set("hint", "the site's root is the project directory tasks run in; site_update sets it"));
    // Where and with what it runs: Laravel's rows in the release that holds artisan, with the site's own
    // PHP version's command-line binary (the Laravel report); every other row in the project.
    const control::TaskSetup setup = control::task_setup(cfg, *site, *row);
    if (!setup.error.empty()) {
        json::Value f = json::Value::object().set("error", setup.error).set("task", task);
        if (!setup.run_as_root.empty()) f.set("run_as_root", json::Value::array().push(setup.run_as_root));
        return answer(409, f);
    }
    // A release behind a symbolic link (current -> releases/N, Deployer's layout): the row's need would
    // refuse it as no Laravel application; said as what it is (the alpha.124 report, problem C).
    if (!setup.link.empty() && std::any_of(row->needs.begin(), row->needs.end(), [](const tasks::Need& n) { return std::string_view(n.path) == "artisan"; })) {
        std::error_code ec;
        if (std::filesystem::symlink_status(std::filesystem::path(setup.dir) / "artisan", ec).type() != std::filesystem::file_type::regular)
            return answer(409, json::Value::object().set("ok", false).set("task", task)
                                   .set("error", "task " + task + " needs " + setup.dir + "/artisan, which does not exist: " + control::linked_release_note(setup)));
    }
    const bool dry_run = body["dry_run"].boolean();
    const std::string key = site->server_names.front();
    // A Laravel Rust or Go site's binary runs only by the checksum a person approved (docs/design-site-operations.md 28.10):
    // the one this approved request is bound to, else the ledger's; the helper hashes the file it runs and refuses another.
    const bool site_binary = std::string_view(row->runtime) == tasks::kSiteBinary;
    std::string approved_sha256;
    if (site_binary) {
        if (approving_ && sitebinary::valid_sha256(body.get("binary_sha256"))) approved_sha256 = std::string(body.get("binary_sha256"));
        else if (const auto b = control::BinaryLedger(control::binary_ledger_path(cfg)).find(key)) approved_sha256 = b->sha256;
    }
    // The site's scheduler timer (2026-11-04, the Laravel answer): schedule_run every minute, quietly.
    // It holds no task slot, so a deploy's migrate is never refused for it, and is skipped while a task
    // runs on the site or the previous minute's still runs; its runs are kept apart from the deploy's
    // output, and the audit log names them only when their outcome changes.
    if (body["scheduled"].boolean()) {
        if (task != "schedule_run" || dry_run)
            return answer(400, json::Value::object().set("error", "scheduled is for schedule_run without dry_run: what the site's scheduler timer runs (site_service_unit)"));
        ScheduleRecord& rec = schedule_[key];
        const auto busy = running_tasks_.find(key);
        if (busy != running_tasks_.end() || scheduling_.count(key)) {
            ++rec.skipped;
            rec.last_skipped_at = now_stamp();
            return answer(409, json::Value::object().set("ok", false).set("skipped", true)
                                   .set("error", busy != running_tasks_.end() ? "a task runs on the site (" + busy->second + "): this minute's schedule_run is skipped"
                                                                              : "the previous minute's schedule_run still runs: this one is skipped"));
        }
        scheduling_.insert(key);
        json::Value sreq = json::Value::object().set("op", "task_run").set("site", key).set("task", task).set("params", params).set("dry_run", false)
                               .set("app", app).set("root", setup.dir).set("user", site->user).set("secrets", site_secrets(*site, setup.dir));
        if (!setup.program.empty()) sreq.set("program", setup.program);
        // Never queued for approval: a changed binary would leave a waiting change every minute. Refused, recorded with the
        // run, and health says why (site_binary_unapproved).
        if (site_binary) sreq.set("entry", site->entry).set("base_url", app_context(cfg, *site).base_url).set("approved_sha256", approved_sha256);
        backend_->task_async(sreq, [this, &s, what = std::string(what), key, done](json::Value r) {
            scheduling_.erase(key);
            ScheduleRecord& rec = schedule_[key];
            const bool ok = r["ok"].boolean();
            const bool changed = rec.runs == 0 || rec.last_ok != ok;
            ++rec.runs;
            if (!ok) ++rec.failures;
            rec.last_at = now_stamp();
            rec.last_ok = ok;
            rec.last_exit = r["exit"].type() == json::Value::Type::number ? r["exit"].num() : -1;
            rec.last_duration_ms = r["duration_ms"].num();
            rec.last_error = std::string(r.get("error"));
            std::string out(r.get("output"));
            if (const auto bg = control::scheduled_in_background(out)) {
                ++rec.background;
                rec.background_at = rec.last_at;
                rec.background_time = std::time(nullptr);
                rec.background_command = *bg;
            }
            if (out.size() > 2048) {
                std::size_t at = out.size() - 2048;
                while (at < out.size() && (static_cast<unsigned char>(out[at]) & 0xc0) == 0x80) ++at;  // never inside a UTF-8 character
                out = out.substr(at);
            }
            rec.last_output = out;
            if (changed)
                audit_peer(s, what, std::string("scheduled schedule_run ") + (ok ? "ran" : "failed: " + rec.last_error) + " as " + std::string(r.get("as")) + " in " +
                                        std::string(r.get("cwd")) + "; later runs are logged only when the outcome changes");
            r.set("outcome_changed", changed);  // ctl --scheduled prints only such a run and a failure, as the audit log names them
            reply(s, ok ? 200 : 409, r);
            done();
        });
        return;
    }
    // A task whose caller names what gets installed (pip_install) runs only once a person approved it
    // with a code from their authenticator app (docs/design-site-operations.md 27, the owner's decision
    // of 2026-11-01): the gate in mutate holds it back, and only the approved change it runs gets here
    // with approving_ set. Before alpha.120 a user_confirmed field of the request was believed, which any
    // process of the agent's own account could send.
    std::string confirmed_how;
    if (row->user_confirm && !dry_run) {
        if (!approving_)
            return answer(428, json::Value::object()
                                   .set("error", "task " + task + " waits for a person's approval with a code from their authenticator app")
                                   .set("warning", tasks::confirmation_warning(key, params.get("packages"), site->user, "")));
        confirmed_how = "approved by " + approving_->approver + " with an authenticator code (approval " + approving_->id + ")";
    }
    if (!dry_run)
        if (const auto it = running_tasks_.find(key); it != running_tasks_.end())
            return answer(409, json::Value::object().set("error", "a task is already running on this site: " + it->second + "; one task per site at a time").set("running", it->second));
    json::Value req = json::Value::object().set("op", "task_run").set("site", key).set("task", task).set("params", params).set("dry_run", dry_run)
                          .set("app", app).set("root", setup.dir).set("user", site->user).set("secrets", site_secrets(*site, setup.dir));
    if (!setup.program.empty()) req.set("program", setup.program);
    if (site_binary) req.set("entry", site->entry).set("base_url", app_context(cfg, *site).base_url).set("approved_sha256", approved_sha256);
    // Who approved this run, kept for the ledger: approving_ is set only around the synchronous call.
    const std::string approver = approving_ ? approving_->approver + " (approval " + approving_->id + ")" : std::string();
    if (python_app(app)) {  // what a Django site's tasks are told (the helper derives the same from the file on disk)
        const AppContext ac = app_context(cfg, *site);
        req.set("project", site->project).set("hosts", ac.hosts).set("origins", ac.origins).set("base_url", ac.base_url)
            .set("https_redirect", ac.https_redirect).set("hsts", ac.hsts);
    }
    if (!dry_run) {
        running_tasks_[key] = task + " (since " + now_stamp() + ")";
        std::string given;
        for (const auto& m : params.members()) given += " " + m.first + "=" + m.second.str();
        audit_peer(s, what, "running task " + task + given + " in " + setup.dir + (confirmed_how.empty() ? std::string() : ", " + confirmed_how));
    }
    const std::vector<std::string> before = dry_run ? std::vector<std::string>{} : validation_errors(*backend_);
    // A running Rails application loads its gems, schema and assets at start: after a task
    // that changes them the answer carries the restart (alpha.33 report, P3), site_service's
    // where the helper runs (F14; the alpha.153 trial), else root's line.
    std::string restart;
    if (service_app(app) && !site->user.empty())
        for (const char* t : {"bundle_install", "db_migrate", "db_prepare", "plugins_migrate", "assets_precompile", "pip_install_requirements",
                              "pip_install", "django_settings", "migrate", "collectstatic", "npm_ci", "npm_run"})
            if (task == t) {
                const std::string unit = "agensio-app-" + site->user + ".service";
                restart = "if " + unit + " already runs (site_service_status " + key + "), " + control::units_restart_step(key, unit, backend_->provision_available()) +
                          " (the application loads this change only when it starts)";
            }
    const bool approved_run = approving_ != nullptr;
    backend_->task_async(req, [this, &s, what = std::string(what), key, task, dry_run, before, restart, request = body, approved_sha256, approver, approved_run,
                               done](json::Value r) {
        if (!dry_run) running_tasks_.erase(key);
        // A binary no person approved (docs/design-site-operations.md 28.10): nothing ran. The request waits for a person's
        // code, bound to the checksum of the very file the helper found; the approved run itself that meets another file is
        // refused, since the file changed after it was shown.
        if (r["binary_unapproved"].boolean() && !dry_run) {
            const json::Value& b = r["binary"];
            const std::string sha(b.get("sha256"));
            if (approved_run || !sitebinary::valid_sha256(sha)) {
                audit_peer(s, what, "refused: " + std::string(r.get("error")));
                reply(s, 409, r.set("hint", "the binary is not the one approved: it changed after the approval was asked for. Run the task again; "
                                            "the new binary waits for its own approval"));
                done();
                return;
            }
            json::Value bound = request;
            bound.set("binary_sha256", sha);
            const std::string reason = std::string(request.get("reason"));
            const std::string why = "runs the site's binary " + std::string(b.get("path")) + ", which " +
                                    (approved_sha256.empty() ? std::string("no person has approved") : std::string("changed since a person approved it")) +
                                    " (SHA-256 " + sha + ", " + std::to_string(static_cast<long long>(b["size"].num())) + " bytes, " +
                                    std::string(b.get("machine")) + "): it runs as the site's account, now and whenever the site's units start it";
            if (auto c = pending_change(s, "/v1/sites/" + key + "/task", bound, reason, {why})) store_pending(s, c, r);
            done();
            return;
        }
        // The binary that ran: recorded when a person approved it here, or when the approved one now lies elsewhere on disk.
        if (!dry_run && r["ran"].boolean() && r["binary"].is_object()) remember_binary(key, r["binary"], approved_run ? approver : std::string(), "task");
        // The whole output stays here; the answer carries its end on success, its start and
        // end on failure, and says how to read the rest.
        if (!dry_run && r["ran"].boolean() && r.get("wrote").empty()) {
            TaskOutput& o = last_output_[key];
            o.task = task;
            o.at = now_stamp();
            o.text = std::string(r.get("output"));
            o.total = r["output_bytes"].num();
            o.cut = r["truncated"].boolean();
            const bool success = r["ok"].boolean();
            const std::size_t head = success ? 0 : 4096, tail = success ? 4096 : 12288;
            if (o.text.size() > head + tail) {
                auto boundary = [&](std::size_t at) {  // never inside a UTF-8 character
                    while (at < o.text.size() && (static_cast<unsigned char>(o.text[at]) & 0xc0) == 0x80) ++at;
                    return at;
                };
                const std::size_t tail_at = boundary(o.text.size() - tail), head_end = boundary(head);
                const std::string marker = "[... " + std::to_string(tail_at - head_end) + " bytes not shown: site_task_output reads the whole output ...]\n";
                r.set("output", o.text.substr(0, head_end) + (head_end ? "\n" : "") + marker + o.text.substr(tail_at));
                r.set("truncated", true);
            }
            r.set("output_kept", static_cast<double>(o.text.size()));
        }
        log_exposures(r);
        const bool ok = r["ok"].boolean();
        if (dry_run) {
            if (ok) reply(s, 200, r.set("hint", "nothing ran; the same call without dry_run runs exactly this"));
            else reply(s, 409, r.set("dry_run", true));
            done();
            return;
        }
        // The audit line says what actually ran (the argv the helper executed), as whom,
        // and how it ended; the output stays in the answer.
        if (!r["ran"].boolean()) {
            audit_peer(s, what, "refused: " + std::string(r.get("error")));
        } else if (!r.get("wrote").empty()) {  // a template row: a fixed file, no program
            audit_peer(s, what, "wrote " + std::string(r.get("wrote")) + " (" + std::string(r.get("mode")) + ") as " + std::string(r.get("as")) +
                                    " from the fixed template of " + std::string(r.get("task")) +
                                    (r.get("replaced").empty() ? std::string() : ", replacing " + std::string(r.get("replaced"))));
        } else {
            std::string argv;
            for (const auto& a : r["argv"].items()) argv += (argv.empty() ? "" : " ") + shell_word(a.str());
            // A row that runs root's interpreter under another name (a site's virtualenv) says both.
            if (const std::string prog(r.get("program")); !prog.empty() && !r["argv"].items().empty() && r["argv"].items().front().str() != prog)
                argv = shell_word(prog) + " as " + argv;
            std::string end = r["timed_out"].boolean() ? "stopped at the time limit"
                              : !r["signal"].is_null() ? "signal " + std::to_string(static_cast<int>(r["signal"].num()))
                              : r["exit"].is_null() ? "did not end" : "exit " + std::to_string(static_cast<int>(r["exit"].num()));
            end += " after " + std::to_string(static_cast<long>(r["duration_ms"].num() / 1000)) + " s";
            if (!r["secured"].items().empty()) end += ", secured " + std::to_string(r["secured"].items().size()) + " credential path(s)";
            audit_peer(s, what, "ran as " + std::string(r.get("as")) + " in " + std::string(r.get("cwd")) + ": " + argv + " -> " + end);
        }
        if (!ok) {
            reply(s, 409, r.set("ok", false));
        } else if (const json::Value fresh = new_errors(before, validation_errors(*backend_)); !fresh.items().empty()) {
            audit_peer(s, what, "ran, but the configuration no longer validates: " + fresh.dump());
            reply(s, 409, r.set("ok", false).set("error", "the task ran, but the configuration no longer validates; agensio -t and a restart would refuse it")
                              .set("errors", fresh).set("hint", "fix what the errors name (health lists them with a fix each), then config_validate"));
        } else {
            if (!before.empty()) r.set("warnings", json::Value::array().push("the configuration already failed validation before this task (health lists the findings); the task itself is fine"));
            json::Value steps = json::Value::array();
            if (!restart.empty()) steps.push(restart);
            if (task == "createsuperuser")
                steps.push("the admin's password is DJANGO_SUPERUSER_PASSWORD in the site's environment: site_env with reveal: [\"DJANGO_SUPERUSER_PASSWORD\"] "
                           "shows it, only when the user asks to see it; the unit site_service_unit renders keeps it from the application "
                           "(UnsetEnvironment=), and the user may change it in the application's admin");
            if (!steps.items().empty()) r.set("next_steps", std::move(steps));
            reply(s, 200, r);
        }
        done();
    });
}

// A site's application environment (services/appenv.*; 2026-09-27 Writebook report): the
// variables its tasks and its service get, SECRET_KEY_BASE above all. Admin only both
// ways; a read is audited with the names it returned, a write with the names it changed,
// never a value.
namespace {

const SiteConfig* env_site(const Config& cfg, std::string_view name, int& status, json::Value& refusal) {
    const SiteConfig* site = control::find_site(cfg, name);
    if (!site) {
        status = 404;
        refusal = json::Value::object().set("error", "no such site").set("site", std::string(name));
        return nullptr;
    }
    if (schedule_app(site->app) && site->env_file.empty()) {
        status = 422;
        refusal = json::Value::object().set("error", "site " + std::string(name) + " names no env_file, the .env its application reads")
                      .set("hint", "site_update with env_file (\"shared/.env\" beside the releases, or \".env\"); site_env and site_env_set then read and write it");
        return nullptr;
    }
    if (!proxy_app(site->app) && !schedule_app(site->app)) {
        status = 422;
        refusal = json::Value::object().set("error", "site " + std::string(name) + " has app = \"" + (site->app.empty() ? std::string("static") : site->app) +
                                                         "\"; a site's environment is for applications agensio runs (app = \"rails\", \"redmine\", \"django\", \"wagtail\", \"node\", \"laravel-rust\", \"laravel-go\" or \"proxy\") "
                                                         "and Laravel sites (app = \"laravel\", or \"php\" with env_file)")
                      .set("app", site->app);
        return nullptr;
    }
    if (!appenv::valid_site(site->server_names.front())) {
        status = 422;
        refusal = json::Value::object().set("error", "the site's first name (" + site->server_names.front() + ") is not a host name an environment file can carry");
        return nullptr;
    }
    return site;
}

std::string joined(const json::Value& names) {
    std::string out;
    for (const auto& n : names.items()) out += (out.empty() ? "" : ", ") + std::string(n.str());
    return out;
}

}  // namespace

void ControlHandler::site_service_action(Stream& s, std::string_view name, const json::Value& body, std::string_view what, std::function<void()> done) {
    const Config& cfg = backend_->running();
    auto answer = [&](int status, const json::Value& v) {
        reply(s, status, v);
        done();
    };
    const SiteConfig* site = control::find_site(cfg, name);
    if (!site) return answer(404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
    const std::string action(body.get("action"));
    if (action != "install" && action != "start" && action != "stop" && action != "restart")
        return answer(400, json::Value::object().set("error", "action is install, start, stop or restart").set("action", action));
    const json::Value render = control::service_unit(*site, cfg);
    if (!render["ok"].boolean()) return answer(409, render);
    const std::string key = site->server_names.front();
    // Without the helper the units are root's to put in place and run: the render, as site_service_unit gives it.
    if (!backend_->provision_available())
        return answer(409, json::Value::object().set("ok", false).set("error", "installing and running units needs the provisioning helper (agensio started as root with [control] provision)")
                               .set("run_as_root", render["run_as_root"]).set("hint", "root runs the run_as_root lines; site_service_status then says whether the units run"));
    const bool dry_run = body["dry_run"].boolean();
    // A Laravel Rust or Go site's binary starts only by the checksum a person approved (docs/design-site-operations.md 28.10).
    std::string approved_sha256;
    if (binary_app(site->app)) {
        if (approving_ && sitebinary::valid_sha256(body.get("binary_sha256"))) approved_sha256 = std::string(body.get("binary_sha256"));
        else if (const auto b = control::BinaryLedger(control::binary_ledger_path(cfg)).find(key)) approved_sha256 = b->sha256;
    }
    const std::string approver = approving_ ? approving_->approver + " (approval " + approving_->id + ")" : std::string();
    const bool approved_run = approving_ != nullptr;
    json::Value req = json::Value::object().set("op", "service").set("site", key).set("action", action).set("dry_run", dry_run);
    if (!approved_sha256.empty()) req.set("approved_sha256", approved_sha256);
    if (!dry_run) audit_peer(s, what, action + " of the site's units" + (approver.empty() ? std::string() : ", approved by " + approver));
    backend_->provision_async(req, [this, &s, what = std::string(what), key, action, dry_run, request = body, approved_sha256, approver, approved_run, render,
                                    done](json::Value r) {
        // A binary no person approved: nothing started, and the request waits for a person's code bound to its checksum.
        if (r["binary_unapproved"].boolean() && !dry_run) {
            const json::Value& b = r["binary"];
            const std::string sha(b.get("sha256"));
            if (approved_run || !sitebinary::valid_sha256(sha)) {
                audit_peer(s, what, "refused: " + std::string(r.get("error")));
                reply(s, 409, r.set("hint", "the binary is not the one approved: it changed after the approval was asked for; ask again"));
                done();
                return;
            }
            json::Value bound = request;
            bound.set("binary_sha256", sha);
            const std::string why = "starts the site's binary " + std::string(b.get("path")) + ", which " +
                                    (approved_sha256.empty() ? std::string("no person has approved") : std::string("changed since a person approved it")) + " (SHA-256 " +
                                    sha + ", " + std::to_string(static_cast<long long>(b["size"].num())) + " bytes, " + std::string(b.get("machine")) + ")";
            if (auto c = pending_change(s, "/v1/sites/" + key + "/service", bound, std::string(request.get("reason")), {why})) store_pending(s, c, r);
            done();
            return;
        }
        if (!dry_run && r["binary"].is_object() && r["ok"].boolean()) remember_binary(key, r["binary"], approved_run ? approver : std::string(), "service");
        if (dry_run) {
            // A refusal's dry run is refused as the call would be: no hint that the call would do it.
            if (r["ok"].boolean()) r.set("hint", "nothing was done; the same call without dry_run does it");
            reply(s, r["ok"].boolean() ? 200 : 409, r.set("dry_run", true));
            done();
            return;
        }
        std::string ran;
        for (const auto& c : r["ran"].items()) ran += (ran.empty() ? "" : "; ") + std::string(c.get("command")) + " -> " + std::to_string(static_cast<int>(c["exit"].num()));
        audit_peer(s, what, r["ok"].boolean() ? action + ": " + (ran.empty() ? std::string("nothing to do") : ran) : "failed: " + std::string(r.get("error")));
        if (!r["ok"].boolean()) r.set("run_as_root", render["run_as_root"]).set("hint", "site_service_logs " + key + " shows why a unit did not start; root can put "
                                                                                         "the units in place by hand with run_as_root");
        else r.set("next_steps", json::Value::array().push("site_service_status " + key + " says whether each unit runs"));
        reply(s, r["ok"].boolean() ? 200 : 409, r);
        done();
    });
}

void ControlHandler::remove_units(const std::string& site, std::function<void(std::string)> then) {
    const SiteConfig* sc = control::find_site(backend_->running(), site);
    if (!sc || !backend_->provision_available() || (!service_app(sc->app) && !site_scheduler(*sc)) || !control::service_unit(*sc, backend_->running())["ok"].boolean()) {
        then("");
        return;
    }
    backend_->provision_async(json::Value::object().set("op", "service").set("site", site).set("action", "remove"), [then](json::Value r) {
        std::string note;
        for (const auto& u : r["written"].items()) note += (note.empty() ? "" : ", ") + std::string(u.str());
        if (!r["ok"].boolean()) then("the site's units were not removed (" + std::string(r.get("error")) + "): root removes them (site_service_unit names them)");
        else then(note.empty() ? std::string() : "the site's units were stopped and removed: " + note);
    });
}

void ControlHandler::forget_binary(const std::string& site) {
    const control::BinaryLedger ledger(control::binary_ledger_path(backend_->running()));
    if (const std::string why = ledger.forget(site); !why.empty()) log_.warn("the ledger of approved binaries: " + why);
}

void ControlHandler::remember_binary(const std::string& site, const json::Value& b, const std::string& approver, const char* how) {
    const control::BinaryLedger ledger(control::binary_ledger_path(backend_->running()));
    const auto prior = ledger.find(site);
    const std::string sha(b.get("sha256")), identity(b.get("identity"));
    if (!sitebinary::valid_sha256(sha)) return;
    control::ApprovedBinary a;
    if (!approver.empty()) {
        a.approved_at = now_stamp();
        a.approved_by = approver;
        a.how = how;
    } else {
        // Not approved here: only the approved checksum met at another place on disk is noted, nothing else.
        if (!prior || prior->sha256 != sha || prior->identity == identity) return;
        a = *prior;
    }
    a.sha256 = sha;
    a.identity = identity;
    a.path = std::string(b.get("path"));
    a.size = b["size"].num();
    if (const std::string why = ledger.record(site, a); !why.empty()) log_.warn("the ledger of approved binaries (" + control::binary_ledger_path(backend_->running()).string() + "): " + why);
}

void ControlHandler::log_exposures(const json::Value& r) {
    for (const auto& n : r["tightened"].items())
        if (n.is_string() && n.str().find("rotate what it holds") != std::string_view::npos) log_.warn("site environment: " + std::string(n.str()));
}

void ControlHandler::site_service(Stream& s, std::string_view name, bool logs, std::function<void()> done) {
    const SiteConfig* site = control::find_site(backend_->running(), name);
    if (!site) {
        reply(s, 404, json::Value::object().set("error", "no such site").set("site", std::string(name)));
        done();
        return;
    }
    if (!schedule_app(site->app) && (!service_app(site->app) || site->user.empty())) {
        reply(s, 409, json::Value::object()
                          .set("error", "site " + site->server_names.front() + " has no application service")
                          .set("hint", "a Rails, Django, Node, Laravel Rust or Laravel Go site (app = \"rails\", \"redmine\", \"django\", \"wagtail\", \"node\", "
                                       "\"laravel-rust\" or \"laravel-go\") with its own user has one, agensio-app-<user>.service, rendered by site_service_unit; "
                                       "a Laravel site has its scheduler there"));
        done();
        return;
    }
    const std::string key = site->server_names.front();
    // A Laravel site (2026-11-04, the Laravel answer): its scheduler, so whoever looks knows one
    // exists before making another: agensio's timer as installed, any cron line that runs schedule:run
    // for the site, and the runs agensio recorded.
    if (schedule_app(site->app) && !logs) {
        backend_->helper_async(json::Value::object().set("op", "app_status").set("site", key), [this, &s, key, done](json::Value r) {
            if (r["busy"].boolean()) {
                reply(s, 503, json::Value::object().set("error", "the provisioning helper did not answer in time (other reads before this one, or a task or an install on a server whose reader did not start); ask again").set("busy", true));
                done();
                return;
            }
            if (!r["ok"].boolean()) {
                reply(s, 409, r);
                done();
                return;
            }
            json::Value v = r["scheduler"];
            const json::Value& ts = v["timer"];
            const bool installed = v["installed"].boolean(), on = installed && (v["enabled"].boolean() || v["active"].boolean());
            const std::size_t crons = v["cron"].items().size();
            std::string cron_text;
            for (const auto& c : v["cron"].items()) cron_text += (cron_text.empty() ? "" : ", ") + std::string(c.get("file")) + " line " + std::to_string(static_cast<long>(c["line"].num()));
            std::string summary;
            json::Value steps = json::Value::array();
            if (on) summary = "agensio's scheduler " + std::string(v.get("timer_unit")) + " is installed and " + std::string(ts.get("ActiveState")) +
                              (std::string(ts.get("LastTriggerUSec")).empty() ? std::string() : ", last started " + std::string(ts.get("LastTriggerUSec"))) +
                              (std::string(ts.get("NextElapseUSecRealtime")).empty() ? std::string() : ", next " + std::string(ts.get("NextElapseUSecRealtime")));
            else if (installed) summary = "agensio's scheduler " + std::string(v.get("timer_unit")) + " is installed but not enabled: it does not run";
            else summary = "agensio's scheduler timer is not installed";
            if (crons) summary += "; cron runs schedule:run for this site (" + cron_text + ")";
            const bool duplicate = (on && crons) || crons > 1;
            if (duplicate) steps.push("two schedulers run every scheduled command twice: keep one (health site_schedule_duplicate says how); make no other");
            else if (on || crons) steps.push("a scheduler exists: make no other");
            else steps.push("no scheduler runs: " + control::units_install_step(key, true) + ", agensio's timer among them");
            if (installed && v["enabled"].boolean() == false && !crons)
                steps.push("site_service " + key + " install enables and starts " + std::string(v.get("timer_unit")) + " (it waits for the person's code)");
            if (v["matches_render"].type() == json::Value::Type::boolean && !v["matches_render"].boolean())
                steps.push("the installed units are not what site_service_unit renders now: site_service " + key + " install writes the render again (it waits for the person's code)");
            // A command started with runInBackground() is ended when schedule:run exits, as whatever a
            // task leaves running is (the alpha.126 report, problem 4): said where the scheduler is looked at.
            const auto it = schedule_.find(key);
            const bool background = it != schedule_.end() && it->second.background;
            if (background) {
                summary += "; a scheduled command runs in background (" + it->second.background_command + "), and agensio ends it when schedule:run exits";
                steps.push("the scheduled command " + it->second.background_command + " uses runInBackground() (last started " + it->second.background_at +
                           "): agensio ends whatever schedule:run leaves running the moment it exits, so that command is cut off at once, and with "
                           "withoutOverlapping() its lock then makes the scheduler skip it for a day (the site task schedule_clear_cache removes the lock); "
                           "the application drops runInBackground() from it (the commands after it in the minute then wait for it) or dispatches its work to the queue");
            }
            json::Value out = json::Value::object().set("ok", true).set("site", key).set("kind", "scheduler").set("summary", summary).set("scheduler", v)
                                  .set("duplicate", duplicate).set("next_steps", std::move(steps));
            if (it != schedule_.end()) {
                const ScheduleRecord& rec = it->second;
                json::Value runs = json::Value::object().set("since_start", static_cast<double>(rec.runs)).set("failed", static_cast<double>(rec.failures))
                                       .set("skipped", static_cast<double>(rec.skipped)).set("last_at", rec.last_at).set("last_ok", rec.last_ok)
                                       .set("last_exit", rec.last_exit).set("last_duration_ms", rec.last_duration_ms).set("last_error", rec.last_error)
                                       .set("last_output_end", rec.last_output).set("last_skipped_at", rec.last_skipped_at);
                if (background)
                    runs.set("background", json::Value::object().set("runs", static_cast<double>(rec.background)).set("last_at", rec.background_at)
                                               .set("command", rec.background_command));
                out.set("runs", std::move(runs));
            } else {
                out.set("runs", json::Value::object().set("since_start", 0.0).set("note", "no scheduled run reached agensio since it started"));
            }
            reply(s, 200, out);
            done();
        });
        return;
    }
    json::Value req = json::Value::object().set("op", logs ? "app_logs" : "app_status").set("site", key);
    if (logs) {
        const std::string lines = control::query_value(s.request.target, "lines");
        const std::string since = control::query_value(s.request.target, "since");
        if (!lines.empty()) {
            const long n = lines.size() <= 4 && lines.find_first_not_of("0123456789") == std::string::npos ? std::strtol(lines.c_str(), nullptr, 10) : 0;
            if (n < 1 || n > 1000) {
                reply(s, 400, json::Value::object().set("error", "lines is 1 to 1000 (200 when absent)"));
                done();
                return;
            }
            req.set("lines", static_cast<double>(n));
        }
        if (!since.empty()) {
            if (since.size() < 2 || since.size() > 5 || since.find_first_not_of("0123456789") != since.size() - 1 ||
                std::string("smhd").find(since.back()) == std::string::npos) {
                reply(s, 400, json::Value::object().set("error", "since is a number and s, m, h or d, e.g. 30m or 3h"));
                done();
                return;
            }
            req.set("since", since);
        }
    }
    const bool python = python_app(site->app), node = node_app(site->app), binary = binary_app(site->app);
    backend_->helper_async(req, [this, &s, key, logs, python, node, binary, done](json::Value r) {
        if (r["busy"].boolean()) {
            reply(s, 503, json::Value::object()
                              .set("error", "the provisioning helper did not answer in time (other reads before this one, or a task or an install on a server whose reader did not start); ask again")
                              .set("busy", true));
        } else if (!r["ok"].boolean()) {
            if (logs) audit_peer(s, "sites/" + key + "/service/logs", "refused: " + std::string(r.get("error")));
            reply(s, 409, r);
        } else if (logs) {
            const std::string& out = r["output"].str();
            const auto count = std::count(out.begin(), out.end(), '\n');
            audit_peer(s, "sites/" + key + "/service/logs", "read " + std::to_string(count) + " lines of the journal of " + std::string(r.get("unit")));
            // A Laravel site's journal is its scheduler's, a oneshot the timer starts each minute: nothing to
            // restart (the alpha.125 report: the hint was the application service's).
            if (r.get("kind") == "scheduler")
                r.set("hint", out.empty() ? "the journal holds nothing for the scheduler in that window: its timer is not installed or not running (site_service_status)"
                                          : "the scheduled runs as systemd kept them, newest last: systemd's start and end lines for each, and the run's "
                                            "record (ok, exit status, the end of artisan's output: a failed command shows as FAIL) only for a run that failed, "
                                            "was skipped or changed the outcome, since a run like the one before prints nothing. The timer starts the next "
                                            "run each minute, so nothing is restarted; after a fix the next minute's run shows it");
            else
                r.set("hint", out.empty() ? "the journal holds nothing for this unit in that window: it never ran, or ran before the window"
                                          : std::string("the application's own lines as systemd kept them, newest last; ") +
                                                (python ? "a Python traceback (its last line names the exception: ModuleNotFoundError, "
                                                          "ImproperlyConfigured, OperationalError), 'Address already in use' or a Gunicorn "
                                                          "'Worker failed to boot'"
                                                 : node ? "a Node stack trace (Error: Cannot find module, EADDRINUSE, EACCES), or the application's own "
                                                          "last words before it exited"
                                                 : binary ? "the application's own last lines before it exited (a panic, 'address already in use', a database it "
                                                            "cannot reach, a missing APP_KEY), each named by its unit, the server's or the queue worker's"
                                                        : "a Ruby backtrace or 'Address already in use'") +
                                                " usually names the cause. After a fix, site_service " + key + " restart");
            reply(s, 200, r);
        } else {
            const json::Value& st = r["state"];
            const std::string unit(r.get("unit")), load(st.get("LoadState")), active(st.get("ActiveState")), sub(st.get("SubState"));
            json::Value steps = json::Value::array();
            std::string summary;
            if (load == "not-found") {
                summary = "no unit " + unit + " on this host: nothing runs the application";
                steps.push(control::units_install_step(key, true));
            } else if (active == "active") {
                summary = "running (" + sub + ") since " + std::string(st.get("ActiveEnterTimestamp")) + ", pid " + std::string(st.get("MainPID"));
                if (st.get("UnitFileState") != "enabled")
                    steps.push("site_service " + key + " install enables " + unit + " at boot, where it does not start now (it waits for the person's code)");
            } else if (active == "failed" || (active == "activating" && sub == "auto-restart")) {
                summary = unit + " failed (" + std::string(st.get("Result")) + ", exit status " + std::string(st.get("ExecMainStatus")) + ")";
                steps.push("site_service_logs " + key + " shows why");
                steps.push("after the fix, " + control::units_restart_step(key, unit, true));
            } else if (active == "inactive") {
                summary = unit + " is stopped";
                steps.push(st.get("UnitFileState") == "enabled" ? "site_service " + key + " start"
                                                                : "site_service " + key + " install enables " + unit + " at boot and starts it (it waits for the person's code)");
                steps.push("site_service_logs " + key + " shows its last run");
            } else {
                summary = unit + " is " + active + " (" + sub + ")";
            }
            // A Laravel Rust or Go site's queue worker beside the server (docs/design-site-operations.md 28.5).
            for (const auto& other : r["units"].items()) {
                if (other.get("kind") != "queue") continue;
                const std::string q(other.get("unit")), qload(other["state"].get("LoadState")), qactive(other["state"].get("ActiveState"));
                if (qload == "not-found") {
                    summary += "; no queue worker " + q + " on this host: queued jobs wait";
                    steps.push("the queue worker: " + control::units_install_step(key, true));
                } else {
                    summary += "; the queue worker " + q + " is " + qactive;
                    if (qactive != "active") steps.push("site_service " + key + " start (site_service_logs " + key + " shows its lines)");
                }
            }
            // And its scheduler, with scheduler = true: the timer as installed, and any cron line that runs schedule:run for the site.
            if (const json::Value& v = r["scheduler"]; v.is_object()) {
                const std::string timer(v.get("timer_unit"));
                const bool on = v["installed"].boolean() && (v["enabled"].boolean() || v["active"].boolean());
                const std::size_t crons = v["cron"].items().size();
                summary += on ? "; the scheduler " + timer + " is on" : v["installed"].boolean() ? "; the scheduler " + timer + " is installed but not enabled"
                                                                                                    : "; the scheduler " + timer + " is not installed";
                if (crons) summary += "; cron runs schedule:run for this site too";
                if (on && crons) steps.push("two schedulers run every scheduled task twice: keep one (health site_schedule_duplicate says how)");
                else if (!on && !crons) steps.push("the scheduler: " + control::units_install_step(key, true));
            }
            r.set("summary", summary);
            if (!steps.items().empty()) r.set("next_steps", std::move(steps));
            reply(s, 200, r);
        }
        done();
    });
}

void ControlHandler::site_env_show(Stream& s, std::string_view name, std::function<void()> done, const json::Value* reveal_given) {
    int status = 0;
    json::Value refusal;
    const SiteConfig* site = env_site(backend_->running(), name, status, refusal);
    if (!site) {
        reply(s, status, refusal);
        done();
        return;
    }
    // Names, lengths and fingerprints; a value only for the names in ?reveal=A,B (the owner's
    // decision after the alpha.27 report: a value returned is in the agent's context and
    // transcript, so it leaves the server only when someone asks for that value).
    json::Value reveal = json::Value::array();
    if (reveal_given)
        for (const auto& n : reveal_given->items())
            if (n.is_string()) reveal.push(n);
    const std::string asked = reveal_given ? std::string() : control::query_value(s.request.target, "reveal");
    for (std::size_t pos = 0; pos < asked.size();) {
        std::size_t comma = asked.find(',', pos);
        if (comma == std::string::npos) comma = asked.size();
        const std::string n = asked.substr(pos, comma - pos);
        pos = comma + 1;
        if (n.empty()) continue;
        if (n.size() > 64 || n.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos) {
            reply(s, 400, json::Value::object().set("error", "reveal names variables: ?reveal=NAME,NAME"));
            done();
            return;
        }
        reveal.push(n);
    }
    const std::string key = site->server_names.front();
    const bool rails = rails_app(site->app), django = python_app(site->app), node = node_app(site->app), laravel = schedule_app(site->app);
    json::Value ereq = json::Value::object().set("op", "env_read").set("site", key).set("reveal", reveal);
    if (laravel) ereq.set("dotenv", true).set("project", site->project_root.empty() ? site->root : site->project_root).set("env_file", site->env_file);
    backend_->env_async(ereq, [this, &s, key, rails, django, node, laravel, done](json::Value r) {
        const std::string what = "sites/" + key + "/env";
        if (!r["ok"].boolean()) {
            audit_peer(s, what, "read refused: " + std::string(r.get("error")));
            reply(s, 409, r);
        } else {
            json::Value names = json::Value::array();
            for (const auto& v : r["variables"].items()) names.push(std::string(v.get("name")));
            std::string line = names.items().empty() ? std::string("read: no variables") : "read the names of " + joined(names);
            if (!r["revealed"].items().empty()) line += "; REVEALED the value of " + joined(r["revealed"]);
            if (!r["tightened"].items().empty()) line += "; tightened: " + joined(r["tightened"]);
            audit_peer(s, what, line);
            log_exposures(r);
            // The hint follows the preset (Django report against alpha.33: a proxy site was told
            // about SECRET_KEY_BASE and tasks it does not have).
            std::string hint;
            if (laravel)
                hint = std::string("the application's own .env (") + std::string(r.get("file")) + "): names, lengths and fingerprints only; a value only for a name in reveal, "
                       "only when the user asked to see it. site_env_set changes it (generate: [\"APP_KEY\"] writes Laravel's key); a release that cached its "
                       "configuration (the optimize task) reads it again only after optimize";
            else if (r["exists"].boolean())
                hint = std::string("names, lengths and fingerprints only (the same fingerprint means the same value); a value is returned only when its "
                                   "name is in reveal, and only when the user asked to see it. site_env_set changes them; ") +
                       (rails || django || node ? "the tasks read the file on their next run, the application when its service restarts"
                                        : "the application reads them when its service restarts, from a unit that loads this file with EnvironmentFile=");
            else if (node)
                hint = "no environment file yet: site_env_set creates it with what the application reads from its environment (an API key, a "
                       "session secret with generate, Uptime Kuma's DATA_DIR); HOST, HOSTNAME, PORT and NODE_ENV are agensio's (the unit binds the application to "
                       "the upstream's loopback address) and refused. The unit site_service_unit renders loads the file";
            else if (django)
                hint = "no environment file yet: site_env_set creates it (generate: [\"DJANGO_SECRET_KEY\"] for the project's secret key, which "
                       "django_settings needs; generate: [\"DJANGO_SUPERUSER_PASSWORD\"] before createsuperuser; set: {\"DATABASE_URL\": ...} for "
                       "a database other than the project's SQLite)";
            else if (rails)
                hint = "no environment file yet: site_env_set creates it (generate: [\"SECRET_KEY_BASE\"] for a Rails application without credentials, "
                       "set: {\"DATABASE_URL\": ...} for its database)";
            else
                hint = "no environment file yet: site_env_set creates it with what the application reads from its environment: set: {NAME: value} for a "
                       "setting or an API key, generate: [NAME] for a random secret (a Django SECRET_KEY, a session secret). The unit that runs the "
                       "application loads the file with EnvironmentFile=" + std::string(r.get("file"));
            r.set("hint", hint);
            reply(s, 200, r);
        }
        done();
    });
}

void ControlHandler::site_env_set(Stream& s, std::string_view name, const json::Value& body, std::string_view what, std::function<void()> done) {
    int status = 0;
    json::Value refusal;
    const SiteConfig* site = env_site(backend_->running(), name, status, refusal);
    if (!site) {
        reply(s, status, refusal);
        done();
        return;
    }
    appenv::Change change;
    if (std::string bad = appenv::parse_change(body, change); !bad.empty()) {
        // A Laravel .env may hold names this call never writes (phpdotenv reads lower-case ones too, which
        // site_env lists): say where those are changed (the alpha.125 report's small item).
        const bool name_refused = bad.find("name") != std::string::npos;
        reply(s, 400, json::Value::object().set("error", bad)
                          .set("hint", std::string("set: {NAME: value}, unset: [NAME], generate: [NAME] (a random secret for a missing name, e.g. SECRET_KEY_BASE)") +
                                           (schedule_app(site->app) && name_refused
                                                ? "; names are upper-case letters, digits and _: a line of the .env under another name (phpdotenv reads lower-case "
                                                  "ones too) is changed with site_file_edit"
                                                : "")));
        done();
        return;
    }
    if (std::string bad = appenv::check_change_for_app(site->app, change); !bad.empty()) {
        reply(s, 400, json::Value::object().set("error", bad));
        done();
        return;
    }
    const std::string key = site->server_names.front();
    const bool dry_run = body["dry_run"].boolean();
    // The preset, for a server without the helper (a Laravel Rust or Go site's APP_KEY); the helper reads it from disk.
    json::Value req = json::Value::object().set("op", "env_write").set("site", key).set("app", site->app);
    for (const char* k : {"set", "unset", "generate"})
        if (!body[k].is_null()) req.set(k, body[k]);
    if (dry_run) req.set("dry_run", true);
    const bool laravel = schedule_app(site->app);
    if (laravel) req.set("dotenv", true).set("project", site->project_root.empty() ? site->root : site->project_root).set("env_file", site->env_file);
    std::string plan;
    auto list = [&](const char* verb, const std::vector<std::string>& names) {
        if (names.empty()) return;
        std::string n;
        for (const auto& x : names) n += (n.empty() ? "" : ", ") + x;
        plan += (plan.empty() ? "" : "; ") + std::string(verb) + " " + n;
    };
    std::vector<std::string> set_names;
    for (const auto& v : change.set) set_names.push_back(v.name);
    list("set", set_names);
    list("unset", change.unset);
    list("generate", change.generate);
    if (!dry_run) audit_peer(s, what, "changing the environment: " + plan);
    // The service's restart (P4 b of the alpha.33 report: it named the example file): a site
    // with a unit of agensio's has site_service restart where the helper runs (F14; the alpha.153
    // trial), root's line without it; any other proxy site's application is started by whatever
    // root set up for it.
    std::string units;
    for (const auto& u : app_unit_names(*site)) units += (units.empty() ? "" : " ") + u;
    const std::string restart = !units.empty()
        ? "the application reads it when its service restarts: the unit site_service_unit renders loads the file (EnvironmentFile=); " +
              control::units_restart_step(key, units, backend_->provision_available())
        : std::string("the application reads it when its service restarts: the unit that runs it must load the file (EnvironmentFile=, the file named above); root restarts that unit");
    const bool django = python_app(site->app);
    // What the change sets against the application's own guide (APP_DEBUG on): said, never refused.
    const std::vector<std::string> cautions = appenv::change_warnings(site->app, change);
    backend_->env_async(req, [this, &s, what = std::string(what), restart, django, laravel, key, dry_run, cautions, done](json::Value r) {
        if (!r["ok"].boolean()) {
            if (!dry_run) audit_peer(s, what, "refused: " + std::string(r.get("error")));
            reply(s, 409, dry_run ? r.set("dry_run", true) : r);
            done();
            return;
        }
        // What the generated values mean beyond the file (the alpha.125 report, problem 3): a service's
        // password is new to that service, which root gives it before anything else; a replaced APP_KEY
        // signs every user out.
        json::Value warnings = json::Value::array(), service_steps = json::Value::array(), root_lines = json::Value::array();
        for (const auto& c : cautions) warnings.push(c);
        for (const auto& g : r["generated"].items()) {
            const std::string gen(g.str());
            bool replaced = false;
            for (const auto& u : r["unset"].items()) replaced = replaced || u.str() == gen;
            const std::string note = appenv::generated_note(gen, replaced);
            if (note.empty()) continue;
            warnings.push(note);
            if (!appenv::service_password(gen)) continue;
            service_steps.push("first, before the application needs it: root sets the new " + gen + " at its service (the site's database user, Redis's password, the "
                               "mail account), reading it with the run_as_root line, which prints it on root's terminal only; never ask for the value here");
            // A .env line may start with export, which the write keeps (the alpha.126 report: the line
            // printed nothing for one).
            root_lines.push("grep -m1 -E '^(export[[:space:]]+)?" + gen + "=' " + shell_word(std::string(r.get("file"))));
        }
        if (dry_run) {  // checked as the write would be, nothing written (the alpha.125 report: the dry run wrote it)
            if (!warnings.items().empty()) r.set("warnings", warnings);
            reply(s, 200, r.set("dry_run", true).set("hint", "nothing was written; the same call without dry_run waits for a person's approval, then makes this change"));
            done();
            return;
        }
        std::string result;
        for (const char* k : {"set", "unset", "generated", "kept", "absent", "tightened"})
            if (!r[k].items().empty()) result += (result.empty() ? "" : "; ") + std::string(k) + " " + joined(r[k]);
        audit_peer(s, what, "environment " + std::string(r.get("file")) + ": " + (result.empty() ? std::string("unchanged") : result) +
                                (r.get("removed").empty() ? "" : "; removed the file, no variable left"));
        log_exposures(r);
        if (!r.get("removed").empty())
            r.set("done", json::Value::array().push("removed " + std::string(r.get("removed")) + ": no variables left (site_env_set creates it again)"));
        if (!r["still_exposed"].items().empty())
            warnings.push(joined(r["still_exposed"]) + (r["still_exposed"].items().size() == 1 ? " still holds the value" : " still hold the values") +
                          " others could read: give " + (r["still_exposed"].items().size() == 1 ? "it" : "them") +
                          " a new value (generate for a generated secret; change a password where it is used too), and health warns until then");
        if (!warnings.items().empty()) r.set("warnings", warnings);
        if (!root_lines.items().empty()) r.set("run_as_root", root_lines);
        json::Value steps = service_steps;
        if (laravel) {  // the application reads its .env at each request, unless its configuration is cached
            steps.push("a release that ran the optimize task keeps the old values in its cached configuration until optimize runs again: site_task " + key + " optimize");
            r.set("next_steps", steps);
            reply(s, 200, r);
            done();
            return;
        }
        // The first admin's DJANGO_SUPERUSER_* names are createsuperuser's alone: the unit unsets
        // them, so no restart hands them to the application (alpha.35 report, P4 c).
        std::size_t superuser = 0, changed = 0;
        for (const char* k : {"set", "unset", "generated", "kept"})
            for (const auto& n : r[k].items()) {
                ++changed;
                if (n.str().starts_with("DJANGO_SUPERUSER_")) ++superuser;
            }
        if (django && superuser)
            steps.push("DJANGO_SUPERUSER_PASSWORD (and _USERNAME, _EMAIL) are read by site_task createsuperuser alone; the unit site_service_unit "
                       "renders removes them from the application's environment (UnsetEnvironment=), so they need no restart");
        if (!django || superuser < changed) {
            steps.push("the tasks read it from their next run");
            steps.push(restart);
        }
        r.set("next_steps", steps);
        if (!r["kept"].items().empty())
            r.set("hint", "kept " + joined(r["kept"]) + ": generate never replaces a value; to rotate one, unset and generate it in one call "
                          "(a new SECRET_KEY_BASE signs every user out and invalidates signed links)");
        reply(s, 200, r);
        done();
    });
}

// ---- a managed site's password users (2026-10-09, design section 25, step 4b) ----

namespace {

// A site whose users the tools keep: one the control plane wrote (a managed file), whose first
// host name names the file. nullptr with the status and the refusal otherwise.
const SiteConfig* users_site(const Config& cfg, std::string_view name, int& status, json::Value& refusal) {
    const SiteConfig* site = control::find_site(cfg, name);
    if (!site) {
        status = 404;
        refusal = json::Value::object().set("error", "no such site").set("site", std::string(name));
        return nullptr;
    }
    const std::string key = site->server_names.front();
    control::SiteSpec spec;
    if (!appenv::valid_site(key) || !control::read_managed(control::site_file(cfg, key), spec)) {
        status = 409;
        refusal = json::Value::object()
                      .set("error", "site " + key + " is not managed by the control plane (hand-written or edited): its [[site.auth]] rules name their own user files")
                      .set("hint", "root keeps that file; `agensio passwd USER` prints a line for it (docs/configuration.md 19b)");
        return nullptr;
    }
    return site;
}

}  // namespace

void ControlHandler::site_auth_users(Stream& s, std::string_view name, std::function<void()> done) {
    int status = 0;
    json::Value refusal;
    const SiteConfig* site = users_site(backend_->running(), name, status, refusal);
    if (!site) {
        reply(s, status, refusal);
        done();
        return;
    }
    const std::string key = site->server_names.front();
#ifdef AGENSIO_HAS_AUTH
    const bool used = authusers::used_by(backend_->running(), authusers::file_of(authusers::dir_of(backend_->running().config_path), key));
#else
    const bool used = false;
#endif
    backend_->auth_users_async(json::Value::object().set("op", "auth_users_read").set("site", key), [this, &s, key, used, done](json::Value r) {
        const std::string what = "sites/" + key + "/auth-users";
        if (!r["ok"].boolean()) {
            audit_peer(s, what, "read refused: " + std::string(r.get("error")));
            reply(s, 409, r);
        } else {
            json::Value names = json::Value::array();
            for (const auto& u : r["users"].items()) names.push(std::string(u.get("name")));
            audit_peer(s, what, names.items().empty() ? std::string("read: no users") : "read the users " + joined(names));
            r.set("used", used);
            r.set("hint", std::string(used ? "a [[site.auth]] rule of the site reads this file, so these users are asked for on its paths. "
                                           : "no [[site.auth]] rule reads this file yet, so nobody is asked for these passwords (site_update with rules.auth puts one "
                                             "in front of a path). ") +
                              "site_auth_user_set adds a user with a generated password (answered once) or changes expires, note and locked; "
                              "site_auth_user_delete removes one. A hash is never shown");
            reply(s, 200, r);
        }
        done();
    });
}

void ControlHandler::site_auth_user_change(Stream& s, std::string_view name, const json::Value& body, bool remove, std::string_view what, std::function<void()> done) {
#ifdef AGENSIO_HAS_AUTH
    int status = 0;
    json::Value refusal;
    const SiteConfig* site = users_site(backend_->running(), name, status, refusal);
    if (!site) {
        reply(s, status, refusal);
        done();
        return;
    }
    const std::string key = site->server_names.front();
    json::Value req = json::Value::object().set("op", "auth_users_write").set("site", key);
    for (const auto& m : body.members())
        if (m.first != "confirm" && m.first != "reason") req.set(m.first, m.second);
    if (remove) {
        if (!body["delete"].is_null() && !body["delete"].boolean()) {
            reply(s, 400, json::Value::object().set("error", "auth-users/delete deletes; drop \"delete\": false"));
            done();
            return;
        }
        req.set("delete", true);
    } else if (body["delete"].boolean()) {
        reply(s, 400, json::Value::object().set("error", "a user is deleted through auth-users/delete (site_auth_user_delete)"));
        done();
        return;
    }
    authusers::Change change;
    if (const std::string bad = authusers::parse_change(req, change); !bad.empty()) {
        reply(s, 400, json::Value::object().set("error", bad)
                          .set("hint", "{\"user\": NAME, \"generate\": true} adds a user with a new password (answered once); expires (YYYY-MM-DD, \"\" for "
                                       "none), note and locked change one; auth-users/delete with {\"user\": NAME} removes one"));
        done();
        return;
    }
    // What is being done, for the audit log: never a password, never a hash.
    std::vector<std::string> plan;
    if (change.remove) plan.emplace_back("delete");
    if (change.generate) plan.emplace_back("a generated password");
    if (!change.hash.empty()) plan.emplace_back("a password hashed by the caller (" + authusers::method_of(change.hash) + ")");
    if (change.locked) plan.emplace_back(*change.locked ? "lock" : "unlock");
    if (change.expires) plan.emplace_back(change.expires->empty() ? std::string("no expiry") : "expires " + *change.expires);
    if (change.note) plan.emplace_back(change.note->empty() ? "no note" : "a note");
    std::string planned;
    for (const auto& p : plan) planned += (planned.empty() ? "" : ", ") + p;
    audit_peer(s, what, "user " + change.user + ": " + planned);
    const Config& cfg = backend_->running();
    const bool used = authusers::used_by(cfg, authusers::file_of(authusers::dir_of(cfg.config_path), key));
    if (used && busy(s)) {
        done();
        return;
    }
    backend_->auth_users_async(req, [this, &s, what = std::string(what), change, planned, used, key, done](json::Value r) {
        if (!r["ok"].boolean()) {
            audit_peer(s, what, "user " + change.user + ": refused: " + std::string(r.get("error")));
            reply(s, 409, r);
            done();
            return;
        }
        const std::string action(r.get("action"));
        std::string result = action == "created" ? std::string("created with ") + (change.generate ? "a generated password" : "a password hashed by the caller")
                             : action == "deleted" ? std::string("deleted")
                             : action == "unchanged" ? std::string("unchanged")
                                                     : "changed: " + planned;
        if (action == "created" && planned.find(", ") != std::string::npos) result += "; " + planned.substr(planned.find(", ") + 2);
        if (!r.get("removed").empty()) result += "; no user left, the file removed";
        json::Value steps = json::Value::array();
        json::Value warnings = json::Value::array();
        steps.push(action == "unchanged" ? "nothing to write: user " + change.user + " is already so" : "wrote " + std::string(r.get("file")));
        const bool reload = action != "unchanged" && used;
        auto answer = [this, &s, what, change, used, action, reload, r, steps, warnings, done](const ReloadOutcome& o, std::string result) mutable {
            if (reload && o.ok) {
                steps.push("reloaded: the change applies to the next request (a login remembered with an old password no longer matches)");
                result += "; reloaded";
            } else if (reload) {
                warnings.push("the password file is written and not in force: the reload was refused (" + o.error + "), so the running server has the users as they were; the next reload that succeeds puts it in force");
                result += "; reload failed: " + o.error;
            }
            audit_peer(s, what, "user " + change.user + ": " + result);
            r.set("done", std::move(steps));
            if (!warnings.items().empty()) r.set("warnings", std::move(warnings));
            if (!r.get("password").empty())
                r.set("hint", "the password above is answered this once and kept nowhere: give it to " + change.user +
                                  " now, by a channel other than this one when you can, and do not write it into a file, a ticket or a commit. A lost one is "
                                  "replaced (generate again), never recovered; the old one stops working at once");
            else if (!used && action != "unchanged" && action != "deleted")
                r.set("hint", "no [[site.auth]] rule of the site reads this file yet, so nobody is asked for this password: site_update with rules.auth "
                              "(agensio ctl site-update NAME --auth /) puts one in front of a path");
            reply(s, 200, r);
            done();
        };
        // The site's file must load with the new users file: set aside, it would keep the old users unannounced.
        if (!reload) answer(ReloadOutcome{}, std::move(result));
        else
            backend_->reload_async(control::site_file(backend_->running(), key).string(), ReloadOptions{},
                                   [answer = std::move(answer), result](const ReloadOutcome& o) mutable { answer(o, result); });
    });
#else
    (void)name;
    (void)body;
    (void)remove;
    (void)what;
    reply(s, 501, json::Value::object().set("error", "this build has no password support (it needs libxcrypt and OpenSSL)"));
    done();
#endif
}


// ---- approvals (docs/design-site-operations.md 27) ----

namespace {
constexpr const char* kApproveHow =
    "A person approves it on the server: agensio ctl approve shows every change waiting and asks for the code from their "
    "authenticator app (one code approves them all); approvals_ask shows the same in an MCP client's own dialog where the client "
    "can ask. No agent can approve it, and no argument of any tool does. approvals_list (GET /v1/approvals) shows what waits and, "
    "once it ran, its answer.";

std::string clean_line(std::string_view text, std::size_t max) {
    std::string out = tasks::clean_text(std::string(text.substr(0, max)));
    for (char& c : out)
        if (c == '\n' || c == '\r') c = ' ';
    return out;
}
}  // namespace

std::string ControlHandler::approval_preview(std::string_view path, const json::Value& body) {
    std::string_view name, action;
    if (path.starts_with("/v1/sites/")) {
        name = path.substr(10);
        if (const std::size_t slash = name.find('/'); slash != std::string_view::npos) {
            action = name.substr(slash + 1);
            name = name.substr(0, slash);
        }
    }
    const SiteConfig* site = backend_ ? control::find_site(backend_->running(), name) : nullptr;
    if (action == "task") {
        const std::string task(body.get("task"));
        std::string t = "task " + task + " on " + std::string(name) + (site && !site->user.empty() ? ", as the account " + site->user : std::string()) + "\n";
        for (const auto& m : body["params"].members()) t += m.first + " = " + std::string(m.second.str()) + "\n";
        // pip's warning for the row that installs what the caller names; a binary's run says what it runs (checked_preview),
        // and until alpha.155 carried this warning too, naming no package.
        const tasks::Row* row = site ? tasks::find(site->app.empty() ? "static" : site->app, task) : nullptr;
        if (row && row->user_confirm) t += tasks::confirmation_warning(std::string(name), body["params"].get("packages"), site->user, "");
        return control::escape_for_terminal(t);
    }
    if (action == "env") {  // the names, never a value
        std::string t;
        if (body["reveal"].is_array()) {
            t = "reveal, from the environment of " + std::string(name) + ":";
            for (const auto& n : body["reveal"].items()) t += " " + std::string(n.is_string() ? n.str() : "?");
            return control::escape_for_terminal(t + "\n");
        }
        t = "change the environment of " + std::string(name) + ":\n";
        for (const auto& [k, v] : body["set"].members()) t += "  set " + k + " (" + std::to_string(v.is_string() ? v.str().size() : 0) + " characters, not shown)\n";
        for (const auto& n : body["unset"].items()) t += "  unset " + std::string(n.is_string() ? n.str() : "?") + "\n";
        for (const auto& n : body["generate"].items()) {
            const std::string g(n.is_string() ? n.str() : "?");
            t += "  generate " + g + " (a random secret)\n";
            bool replaced = false;
            for (const auto& u : body["unset"].items()) replaced = replaced || (u.is_string() && u.str() == g);
            if (const std::string note = appenv::generated_note(g, replaced); !note.empty()) t += "    note: " + note + "\n";
        }
        return control::escape_for_terminal(t);
    }
    if (action == "auth-users") {  // the user and what changes, never a hash
        std::string t = "the password user " + std::string(body.get("user")) + " of " + std::string(name) + ":";
        if (body["generate"].boolean()) t += " a new generated password";
        if (!body.get("hash").empty()) t += " a password hashed on the person's terminal";
        for (const char* k : {"expires", "note"})
            if (body[k].is_string()) t += std::string(", ") + k + " " + std::string(body[k].str());
        if (body["locked"].type() == json::Value::Type::boolean) t += body["locked"].boolean() ? ", locked" : ", unlocked";
        return control::escape_for_terminal(t + "\n");
    }
    if (path.starts_with("/v1/trash/")) return control::escape_for_terminal(path == "/v1/trash/expire" ? "remove every expired trash entry for good\n" : "remove the trash entry " + std::string(path.substr(10, path.size() - 10 - 7)) + " for good\n");
    // Any other change: the request as it would run, without the fields every request carries.
    json::Value shown = json::Value::object();
    for (const auto& [k, v] : body.members())
        if (k != "confirm" && k != "reason" && k != "hash" && k != "password") shown.set(k, v);
    return control::escape_for_terminal("POST " + std::string(path) + "\n" + shown.dump());
}

std::shared_ptr<control::PendingChange> ControlHandler::pending_change(Stream& s, std::string_view path, const json::Value& body, std::string_view reason,
                                                                       std::vector<std::string> why) {
    auto c = std::make_shared<control::PendingChange>();
    c->id = control::new_approval_id();
    if (c->id.empty() || !totp::available()) {
        reply(s, 503, json::Value::object().set("error", "this change waits for a person's approval, and this agensio was built without OpenSSL, which approvals need"));
        return nullptr;
    }
    c->path = std::string(path);
    c->body = body.dump();
    c->uid = s.conn.peer_uid;
    c->gid = s.conn.peer_gid;
    c->role = s.conn.role;
    c->client = clean_line(s.request.headers.get("x-agensio-client"), 80);
    c->reason = clean_line(reason, 300);
    c->reasons = std::move(why);
    c->preview = approval_preview(path, body);
    return c;
}

void ControlHandler::store_pending(Stream& s, const std::shared_ptr<control::PendingChange>& c, const json::Value& checked) {
    const std::time_t now = std::time(nullptr);
    // A site's units put in place (docs/design-site-operations.md 28.9): when they would start a binary no person approved,
    // the same approval covers it, bound to the checksum its dry run found, so one code approves both.
    if (c->path.ends_with("/service") && checked["binary"].is_object() && !checked["binary_approved"].boolean()) {
        json::Value body;
        std::string err;
        json::parse(c->body, body, err);
        const json::Value& b = checked["binary"];
        if (sitebinary::valid_sha256(b.get("sha256")) && body.get("binary_sha256").empty()) {
            body.set("binary_sha256", b.get("sha256"));
            c->body = body.dump();
            c->reasons.push_back("starts the site's binary " + std::string(b.get("path")) + ", which no person has approved (SHA-256 " + std::string(b.get("sha256")) + ", " +
                                 std::to_string(static_cast<long long>(b["size"].num())) + " bytes, " + std::string(b.get("machine")) + ")");
        }
    }
    // A file change: the person reads the change itself, made from its dry run (what is there now, the
    // diff, what the path does); the stored request is bound to the file it was shown against, so a
    // file changed meanwhile refuses the approved write (design 27.3).
    if (c->path.ends_with("/file") && checked.is_object()) {
        const std::string name = c->path.substr(10, c->path.size() - 10 - 5);
        if (const SiteConfig* site = control::find_site(backend_->running(), name)) {
            json::Value body;
            std::string err;
            json::parse(c->body, body, err);
            const std::string site_root = site->project_root.empty() ? site->root : site->project_root;
            c->preview = control::escape_for_terminal(file_preview(*site, site_root, body, checked, c->reasons));
            const std::string op(body.get("op"));
            if (body.get("if_sha256").empty()) {
                if (op == "write" || op == "edit") {
                    const json::Value& cur = checked["current"];
                    if (!cur["exists"].boolean()) body.set("if_sha256", "absent");
                    else if (!cur.get("sha256").empty()) body.set("if_sha256", cur.get("sha256"));
                } else if (op == "delete" && !checked.get("sha256").empty()) {
                    body.set("if_sha256", checked.get("sha256"));
                }
            }
            c->body = body.dump();
        }
    }
    if (checked.is_object() && !c->path.ends_with("/file")) {
        std::string_view act = c->path == "/v1/sites" ? std::string_view("create") : std::string_view();
        if (const std::size_t slash = c->path.find('/', 10); c->path.starts_with("/v1/sites/") && slash != std::string::npos) act = std::string_view(c->path).substr(slash + 1);
        json::Value body;
        std::string err;
        json::parse(c->body, body, err);
        const std::string more = checked_preview(c->path, act, body, checked, c->reasons);
        if (!more.empty()) c->preview = control::escape_for_terminal(more);
    }
    const std::string id = c->id, first = c->reasons.front(), what = c->path.substr(4) + (c->reason.empty() ? "" : " (" + c->reason + ")");
    c->created = now;  // the answer is made before the store sets it (alpha.120's first build answered an age of 56 years)
    json::Value answer = control::pending_json(*c, now, false);
    if (!approvals_.add(*c, now)) {
        reply(s, 429, json::Value::object().set("error", std::to_string(control::ApprovalStore::kMaxWaiting) +
                                                              " changes already wait for approval: a person approves or rejects them first (agensio ctl approve)"));
        return;
    }
    audit_peer(s, what, "waits for approval " + id + ": " + first);
    answer.set("ok", true).set("pending", true).set("approve", kApproveHow);
    reply(s, 202, answer);
}

std::optional<bool> ControlHandler::gate(Stream& s, WorkerState& ws, std::string_view path, std::string_view action, const json::Value& body,
                                         std::vector<std::string> why, std::function<void()>& done) {
    const std::string_view reason = body.get("reason");
    if (approving_) {
        std::string more;
        for (const std::string& w : why)
            if (std::find(approving_->reasons.begin(), approving_->reasons.end(), w) == approving_->reasons.end()) more += (more.empty() ? "" : "; ") + w;
        if (more.empty()) return std::nullopt;
        audit_peer(s, std::string(path.substr(4)), "refused: not what was approved, it also " + more);
        reply(s, 409, json::Value::object().set("error", "the site changed since this was approved, and now the change also " + more + ": nothing was done")
                          .set("hint", "look at the site as it is (site_show) and send the change again"));
        return false;
    }
    if (why.empty()) return std::nullopt;
    if (!body["dry_run"].boolean()) return queue_for_approval(s, ws, path, action, body, reason, std::move(why), done);
    json::Value list = json::Value::array();
    for (const std::string& w : why) list.push(w);
    notes_[&s] = std::move(list);
    return std::nullopt;
}

bool ControlHandler::queue_for_approval(Stream& s, WorkerState& ws, std::string_view path, std::string_view action, const json::Value& body,
                                        std::string_view reason, std::vector<std::string> why, std::function<void()>& done) {
    auto c = pending_change(s, path, body, reason, std::move(why));
    if (!c) return false;
    // Stored only once it is known to be one that would run: a person is never asked about a change
    // that fails anyway (design 27.3). The dry run's answer goes with it: for a task, the exact argv.
    auto store = [this, &s, c](const json::Value& checked) { store_pending(s, c, checked); };
    const bool update = path.starts_with("/v1/sites/") && action.empty(), create = path == "/v1/sites";
    // The environment's change too (the alpha.125 report, problem 1: an open quote and lower-case names
    // were stored, and failed only once approved); never a reveal, whose dry run is no answer to store.
    const bool checkable = action == "task" || action == "file" || action == "install" || action == "copy" || action == "service" || update || create ||
                           (action == "env" && !env_reveal_only(body));
    c->secret_result = (action == "file" && body.get("op") == "read") || (action == "env" && body["reveal"].is_array()) ||
                       (action == "auth-users" && body["generate"].boolean());
    if (!checkable || !done) {
        store(json::Value());
        return false;
    }
    auto rs = std::make_shared<Stream>();
    if (action == "file") binding_runs_[rs.get()] = rs;
    rs->request.method = Method::post;
    rs->conn.peer_uid = s.conn.peer_uid;
    rs->conn.peer_gid = s.conn.peer_gid;
    rs->conn.role = s.conn.role;
    json::Value dry = body;
    dry.set("dry_run", true);
    rs->response.buffer = dry.dump();
    auto finish = done;
    auto once = std::make_shared<bool>(false);
    std::function<void()> after = [this, &s, rs, store, finish, once]() {
        if (*once) return;
        *once = true;
        binding_runs_.erase(rs.get());
        std::string text = rs->response.buffer;
        if (!text.empty() && text.back() == '\n') text.pop_back();
        json::Value v;
        std::string err;
        if (!json::parse(text, v, err)) v = json::Value::object().set("error", text);
        // Refused as it would be, nothing stored: a dry run's refusal, or one that says ok: false (a
        // site's prerequisites missing, with root's commands to run first), unless the helper does them in
        // the real run (helper_fixes: the account and the layout of a new site).
        if (rs->response.status != 200) reply(s, rs->response.status, v);
        else if (v.is_object() && v["ok"].type() == json::Value::Type::boolean && !v["ok"].boolean() && !v["helper_fixes"].boolean()) reply(s, 409, v);
        else if (v.is_object() && v["unchanged"].boolean()) reply(s, 200, v["secured"].boolean() ? without_digest(v) : v);  // the file holds that text already: nothing to do, nothing to approve
        else store(v);
        finish();
    };
    std::function<void()> d = after;
    if (!mutate(*rs, ws, path, d)) after();
    return true;
}

namespace {
// A read's content is handed out once (design 27.3): the first answer that carries it marks it taken
// and drops it from the record, so it is not in the server's memory a moment longer than needed.
void take_read_once(control::PendingChange& c, json::Value& v) {
    if (!c.secret_result || c.result_taken || c.state != control::PendingChange::State::done) return;
    c.result_taken = true;  // the caller built `v` from the result before: this one answer carries it
    c.result = json::Value::object().set("ok", true).set("note", "the secret was handed out once already");
    (void)v;
}
}  // namespace

void ControlHandler::approvals_get(Stream& s, std::string_view id) {
    const std::time_t now = std::time(nullptr);
    if (id.empty()) {
        json::Value list = json::Value::array();
        std::size_t waiting = 0;
        for (control::PendingChange* c : approvals_.all(now)) {
            if (c->state == control::PendingChange::State::waiting) ++waiting;
            json::Value v = control::pending_json(*c, now, true).set("text", control::pending_text(*c, now));
            if (c->secret_result && v["result"].is_object())  // a secret: only GET /v1/approvals/ID, once
                v.set("result", json::Value::object().set("ok", true).set("note", "the secret is handed out once, to approvals_list with this id (GET /v1/approvals/" + c->id + ")"));
            list.push(std::move(v));
        }
        reply(s, 200, json::Value::object().set("waiting", static_cast<double>(waiting)).set("approvals", std::move(list)).set("approve", kApproveHow));
        return;
    }
    control::PendingChange* c = approvals_.find(id, now);
    if (!c) {
        reply(s, 404, json::Value::object().set("error", "no approval " + std::string(id) + ": unknown, or older than ten minutes"));
        return;
    }
    json::Value v = control::pending_json(*c, now, true).set("text", control::pending_text(*c, now));
    // A secret goes to the account that asked for it (security page row 56), never to another admin
    // account that read the id in the list (the alpha.127 report's open question: any did).
    if (c->secret_result && s.conn.peer_uid != c->uid) {
        if (v["result"].is_object()) {
            v.set("result", json::Value::object().set("ok", true).set("note", "the secret is handed out once, to the account that asked for it (uid " + std::to_string(c->uid) + ")"));
            audit_peer(s, "approvals/" + c->id, "secret not handed out: uid " + std::to_string(c->uid) + " asked for it");
        }
    } else {
        take_read_once(*c, v);
    }
    reply(s, 200, v);
}

bool ControlHandler::approvals_post(Stream& s, WorkerState& ws, std::string_view rest, const json::Value& body, std::function<void()>& done) {
    const std::time_t now = std::time(nullptr);
    if (!rest.empty()) {
        if (!rest.ends_with("/reject")) {
            reply(s, 404, json::Value::object().set("error", "unknown command").set("path", "/v1/approvals/" + std::string(rest)));
            return false;
        }
        const std::string id(rest.substr(0, rest.size() - 7));
        if (!approvals_.reject(id, now)) {
            reply(s, 404, json::Value::object().set("error", "no change " + id + " waits for approval"));
            return false;
        }
        audit_peer(s, "approvals/" + id + "/reject", "rejected, nothing ran");
        reply(s, 200, json::Value::object().set("ok", true).set("rejected", id));
        return false;
    }
    if (!done || !backend_) {
        reply(s, 503, json::Value::object().set("error", "approving needs an asynchronous caller"));
        return false;
    }
    const std::string code(body.get("code"));
    if (code.size() != totp::kDigits || code.find_first_not_of("0123456789") != std::string::npos) {
        reply(s, 400, json::Value::object().set("error", "code is the six digits an authenticator app shows"));
        return false;
    }
    // The changes approved: exactly those named, each still waiting. Never "whatever waits now": a change
    // queued after the person read the list would ride on their code.
    auto ids = std::make_shared<std::vector<std::string>>();
    if (!body["ids"].is_array() || body["ids"].items().empty()) {
        reply(s, 400, json::Value::object().set("error", "ids names the changes the person read (agensio ctl approve and approvals_ask send them)"));
        return false;
    }
    {
        for (const auto& e : body["ids"].items()) {
            const control::PendingChange* c = e.is_string() ? approvals_.find(e.str(), now) : nullptr;
            if (!c || c->state != control::PendingChange::State::waiting) {
                reply(s, 409, json::Value::object().set("error", "no change " + (e.is_string() ? e.str() : std::string("?")) + " waits for approval: approved, rejected, or older than ten minutes"));
                return false;
            }
            ids->push_back(c->id);
        }
        // In the order they were queued, whatever order the ids came in: a deploy queues the install
        // before the switch to it, and a batch stops at its first failure.
        std::vector<std::string> queued;
        for (const control::PendingChange* c : approvals_.all(now)) queued.push_back(c->id);
        std::stable_sort(ids->begin(), ids->end(), [&](const std::string& a, const std::string& b) {
            return std::find(queued.begin(), queued.end(), a) < std::find(queued.begin(), queued.end(), b);
        });
    }
    std::string list;
    for (const auto& id : *ids) list += (list.empty() ? "" : ", ") + id;
    auto proceed = [this, &s, &ws, ids, list, done](bool ok, std::string approver, std::string error, double locked_until) {
        if (!ok) {
            audit_peer(s, "approvals (" + list + ")", "refused: " + error);
            refused_codes_.push_back(std::time(nullptr));
            json::Value answer = json::Value::object().set("ok", false).set("error", error);
            if (locked_until > 0) answer.set("locked_until", locked_until);
            reply(s, 403, answer);
            done();
            return;
        }
        const std::time_t at = std::time(nullptr);
        for (const auto& id : *ids)
            if (control::PendingChange* c = approvals_.find(id, at); c && c->state == control::PendingChange::State::waiting) {
                c->state = control::PendingChange::State::running;
                c->approver = approver;
            }
        audit_peer(s, "approvals (" + list + ")", "approved by " + approver);
        run_approved(ids, 0, ws, [this, &s, ids, approver, done]() {
            const std::time_t end = std::time(nullptr);
            json::Value results = json::Value::array();
            for (const auto& id : *ids)
                if (const control::PendingChange* c = approvals_.find(id, end)) {
                    json::Value v = control::pending_json(*c, end, true);
                    if (c->secret_result && v["result"].is_object())  // a secret: approvals_list with the id hands it out, once
                        v.set("result", json::Value::object().set("ok", true).set("note", "the secret is handed out once, by approvals_list with the id (GET /v1/approvals/" + id + ")"));
                    results.push(std::move(v));
                }
            reply(s, 200, json::Value::object().set("ok", true).set("approved_by", approver).set("results", std::move(results)));
            done();
        });
    };
    if (backend_->provision_available()) {
        backend_->provision_async(json::Value::object().set("op", "approval_check").set("code", code), [this, &s, list, proceed, done](json::Value r) {
            // The reader held by other reads past Provisioner::kReadWait: the code was not checked, so it
            // is no refused code (health counts those) and nothing is approved; the same code may be sent
            // again while it lives.
            if (r["busy"].boolean()) {
                audit_peer(s, "approvals (" + list + ")", "not checked: the helper's reader was busy");
                reply(s, 503, json::Value::object().set("ok", false).set("busy", true)
                                  .set("error", "the code was not checked: the provisioning helper's reader was busy with other reads; send it again"));
                done();
                return;
            }
            proceed(r["ok"].boolean(), std::string(r.get("approver")), std::string(r.get("error")), r["locked_until"].num());
        });
    } else {
        const auto r = approval_checker_.check(approvers::dir_of(backend_->running()), ::geteuid(), code, static_cast<std::int64_t>(now));
        proceed(r.ok, r.approver, r.error, static_cast<double>(r.locked_until));
    }
    return true;
}

ControlHandler::ApprovalFacts ControlHandler::approval_facts(std::time_t now) {
    std::erase_if(refused_codes_, [&](std::time_t at) { return now - at > 3600; });
    ApprovalFacts f;
    f.refused_last_hour = static_cast<int>(refused_codes_.size());
    f.bridge_as_root = bridge_root_seen_ != 0 && now - bridge_root_seen_ < 7 * 86400;
    return f;
}

void ControlHandler::run_approved(std::shared_ptr<std::vector<std::string>> ids, std::size_t next, WorkerState& ws, std::function<void()> finished) {
    for (; next < ids->size(); ++next) {
        control::PendingChange* c = approvals_.find((*ids)[next], std::time(nullptr));
        if (!c || c->state != control::PendingChange::State::running) continue;
        // The stored request, as its requester sent it, through the same code path: a stream of its
        // own carries the requester's identity and the body, and receives the answer.
        auto rs = std::make_shared<Stream>();
        rs->request.method = Method::post;
        rs->conn.peer_uid = c->uid;
        rs->conn.peer_gid = c->gid;
        rs->conn.role = c->role;
        rs->response.buffer = c->body;
        const std::string id = c->id, path = c->path;
        auto once = std::make_shared<bool>(false);
        std::function<void()> after = [this, rs, id, ids, next, &ws, finished, once]() {
            if (*once) return;
            *once = true;
            const std::time_t at = std::time(nullptr);
            if (control::PendingChange* p = approvals_.find(id, at)) {
                p->status = rs->response.status;
                std::string text = rs->response.buffer;
                if (!text.empty() && text.back() == '\n') text.pop_back();
                json::Value v;
                std::string err;
                if (!json::parse(text, v, err)) v = json::Value::object().set("answer", text);
                p->result = std::move(v);
                p->state = p->status >= 200 && p->status < 300 ? control::PendingChange::State::done : control::PendingChange::State::failed;
                p->finished = at;
                // A batch stops at its first failure: the changes approved after it in the same code are
                // not run (the Laravel answer: a deploy queues the install, the switch to it and the
                // deletes of older releases together, and a switch after a failed install serves a release
                // that is not there).
                if (p->state == control::PendingChange::State::failed)
                    for (std::size_t k = next + 1; k < ids->size(); ++k)
                        if (control::PendingChange* later = approvals_.find((*ids)[k], at); later && later->state == control::PendingChange::State::running) {
                            later->state = control::PendingChange::State::skipped;
                            later->status = 0;
                            later->finished = at;
                            later->result = json::Value::object().set("ok", false).set("error", "not run: " + id + " (" + p->path.substr(3) + "), approved with it and before it, failed; queue it again when that is fixed");
                        }
            }
            run_approved(ids, next + 1, ws, finished);
        };
        approving_ = c;
        std::function<void()> d = after;
        const bool deferred = mutate(*rs, ws, path, d);
        approving_ = nullptr;
        if (!deferred) after();
        return;
    }
    finished();
}

}  // namespace agensio
