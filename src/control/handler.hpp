// The control API (phase F): HTTP/1.1 + JSON on the control socket, answered inline on
// worker 0. Every command names the role it needs; the peer's role was decided at accept
// from its credentials (control/roles.hpp) and travels in ConnectionInfo. Mutating
// commands (F3) and refusals are written to the audit log, one line each.
#pragma once

#include <ctime>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <memory>
#include <string>
#include <string_view>

#include "config.hpp"
#include "control/approvals.hpp"
#include "control/probe.hpp"
#include "control/roles.hpp"
#include "control/sites.hpp"
#include "core/stream.hpp"
#include "core/worker_state.hpp"
#include "services/approvers.hpp"
#include "services/json.hpp"
#include "services/log.hpp"

namespace agensio {

// What a reload with the PHP pools around it may go past (docs/design-php-versions.md 6.1, 7):
// a version's reload cutting the requests in flight, and what the application needs of a version.
struct ReloadOptions {
    bool cut_requests = false;
    bool ignore_requirements = false;
};

// What a reload with the PHP pools around it did (docs/design-php-versions.md 6.1).
struct ReloadOutcome {
    bool ok = false;
    std::string error;
    std::vector<std::string> warnings;  // what the preflight said and nothing refused
    // A preflight's refusal: {"problems": [{site, message, run_as_root, cut_requests, requirements}],
    // "run_as_root": [...], "cut_requests" / "ignore_requirements": true when that option would let it go
    // ahead}; null otherwise.
    json::Value refusal;
    // The helper's answers for the phases that ran: {"up": ..., "full": ...}; null without the helper.
    json::Value pools;
};

// What the server answers with; the handler never touches server internals itself.
struct ControlBackend {
    virtual ~ControlBackend() = default;
    virtual json::Value status() = 0;
    virtual json::Value sites() = 0;
    virtual json::Value site(std::string_view name, bool& found) = 0;
    virtual json::Value validate() = 0;
    virtual json::Value logs(std::string_view target) = 0;  // the request target with its query
    // The same on a thread of its own, `done` on worker 0: a window across the rotation reads and
    // inflates the rotated files (the alpha.101 report), which must not hold up a worker.
    virtual void logs_async(std::string target, std::function<void(json::Value)> done) = 0;
    virtual json::Value health() = 0;
    // Health with what only a request to the sites shows (control/probe.hpp): the requests on a thread
    // of their own, the answer posted back to the control socket's worker.
    virtual void health_async(std::function<void(json::Value)> done) = 0;
    // The home pages of `probes` asked the same way, on a thread of their own; `done` then runs on
    // worker 0. What the answers carry is noted by the request path (an application's own HSTS,
    // docs/redirects.md 4.5), which the caller reads afterwards.
    virtual void probe_async(std::vector<control::CanonicalProbe> probes, std::function<void()> done) = 0;
    // php_versions (docs/configuration.md 7b): the PHP versions installed and installable, gathered
    // on a thread (their programs run), through the helper as root when it is free; on worker 0 after.
    virtual void php_versions_async(std::function<void(json::Value)> done) = 0;
    // Mutations (F3). Each returns false with `error` when refused; nothing changed then.
    // `must_load`: the site file the change wrote; the reload is refused if that file would be
    // set aside (docs/design-site-operations.md 26), so a change is never reported done for a
    // site that is not served. Other files set aside keep their last good version.
    virtual bool reload_now(std::string& error, std::string_view must_load = {}) = 0;
    // The same with the PHP pools around it (docs/design-php-versions.md 6.1): a site's new pool comes up
    // before agensio sends it there, the pools no site has any more go after; the phases run off the
    // workers and `done` runs on worker 0. `opts`: go ahead though a version's reload would cut the
    // requests in flight (no process_control_timeout), or though the application's requirements are not met.
    virtual void reload_async(std::string must_load, ReloadOptions opts, std::function<void(ReloadOutcome)> done) = 0;
    // One of these is still under way: another is refused, so a change that needs one is not begun.
    virtual bool reloading() = 0;
    // An automatic certificate: an order started (`message` says so). A site with its own files
    // (step T3): they are loaded now, `message` saying what happened; false when they could not be.
    virtual bool renew_certificate(std::string_view site, std::string& error, std::string& message) = 0;
    // Every log reopened: the files that did not open again, [{path, writers, error}] (their lines go on into the
    // file opened before), [] when all did.
    virtual json::Value reopen_logs() = 0;
    virtual const Config& running() = 0;
    // The restart-only keys the running configuration has other values for than the server
    // started with (control::restart_needed): kept until a restart.
    virtual std::vector<std::string> restart_pending() = 0;
    // HTTP/3 the last reload could not bind for a reason a restart does not fix (a port another
    // process holds: the alpha.112 report); a reload tries again. The reload's answer names them.
    virtual std::vector<control::H3BindProblem> h3_unbound() { return {}; }
    virtual bool privileged() = 0;  // still root (before the drop): a reload can bind any port
    // The provisioning helper (F8): available when the server started as root with
    // [control] provision = true. `provision` sends one request and returns its reply.
    virtual bool provision_available() = 0;
    virtual json::Value provision(const json::Value& req) = 0;
    // site-install and site-copy (F9): run off the worker (a download can take minutes) and
    // call `done` on worker 0 with the result. Through the helper as the site's account
    // when there is one, else on a thread of this process as its own account. `req.op`
    // "file_copy" selects the copy; anything else is an install.
    virtual void install_async(const json::Value& req, std::function<void(json::Value)> done) = 0;
    virtual std::string uploads_dir() = 0;  // "" when uploads are not possible (no state directory)
    // A site task (F13): off the worker, `done` on worker 0. Through the helper as the site's
    // account (the helper takes the site's name, the task and its parameters, and derives
    // the rest from the configuration on disk), else on a thread as this process's account
    // with the request's root, app and secrets.
    virtual void task_async(const json::Value& req, std::function<void(json::Value)> done) = 0;
    // A site's application environment (services/appenv.*): req.op "env_read" or "env_write"
    // with the site's first host name and the change. Off the worker (the helper may be busy
    // with a task for minutes), `done` on worker 0. Through the helper, whose files are
    // root's, else as this process's own account in its own directory.
    virtual void env_async(const json::Value& req, std::function<void(json::Value)> done) = 0;
    // A managed site's password users (services/authusers.*, 2026-10-09): req.op "auth_users_read"
    // or "auth_users_write" with the site's first host name and, for a write, the change. Off the
    // worker (hashing a generated password takes tens of milliseconds, the helper may be busy with
    // a task), `done` on worker 0. Through the helper, whose files are root's with the server's
    // group, else as this process's own account in its own directory.
    virtual void auth_users_async(const json::Value& req, std::function<void(json::Value)> done) = 0;
    // Whether a site has an environment file: 1 yes, 0 no, -1 unknown (the helper is busy
    // with a task; it is never waited for). Milliseconds, on worker 0.
    // `exposed` receives the names in it that others could read and nobody rotated.
    virtual int env_file_state(std::string_view site, std::vector<std::string>& exposed) = 0;
    // One read-only helper request (app_status, app_logs, host_protection, trash_list) off the
    // worker, `done` on worker 0; served by the helper's reader, which no task holds (waiting for
    // other reads at most Provisioner::kReadWait), or without a reader never waited for while a task
    // holds the helper ({"busy": true} then). Without the helper: {"ok": false, "error"}.
    virtual void helper_async(const json::Value& req, std::function<void(json::Value)> done) = 0;
    // One helper request that waits its turn (the trash operations of F12b: a rename, a
    // removal of a tree, a listing), off the worker, `done` on worker 0. Without the helper:
    // {"ok": false, "error"}.
    virtual void provision_async(const json::Value& req, std::function<void(json::Value)> done) = 0;
};

class ControlHandler {
public:
    explicit ControlHandler(ErrorLog& log) : log_(log) {}
    void attach(ControlBackend* backend, LogRegistry* logs, int audit_sink) noexcept {
        backend_ = backend;
        logs_ = logs;
        audit_ = audit_sink;
    }

    // Reads the request body when there is one, answers, then runs `done` (inline when
    // nothing had to be read). The connection keeps itself alive across it. A PUT to
    // /v1/uploads/NAME streams its body to a file instead of memory; a site install
    // finishes later, on the callback the backend runs.
    void start(Stream& s, WorkerState& ws, std::function<void()> done);
    // Answers s.request (ws.path is the normalised target) with the body in s.response.buffer.
    void handle(Stream& s, WorkerState& ws);
    // True when the reply is deferred and `done` will be run later (site install).
    // `path`: the request's own path. The worker's scratch (ws.path) is the request routed last, which
    // is another one by the time a body that came after its head has been read.
    bool handle_deferred(Stream& s, WorkerState& ws, std::string_view path, std::function<void()>& done);

    // One audit line: who (uid, gid, role), what, and the outcome.
    void audit(long uid, long gid, Role role, std::string_view what, std::string_view result);

    // What health says of approvals (docs/approvals.md 4): codes refused in the last hour, and whether a
    // request through the MCP bridge came from root, which could read the approvers' secrets.
    struct ApprovalFacts {
        int refused_last_hour = 0;
        bool bridge_as_root = false;
    };
    ApprovalFacts approval_facts(std::time_t now);

    // While one lives (on worker 0, around a backend's answer to a command), the first reply is made
    // with `status`, whatever the command would answer: 500 for an answer made from an internal error
    // of the command's thread, 503 with Retry-After when no thread took it (the memory-safety review of
    // 2026-11-19, M19). Only the first: the reply's completion may read and answer the connection's
    // next request inline, which answers as itself.
    class AnswerAs {
    public:
        AnswerAs(ControlHandler& h, int status) noexcept : h_(h), saved_(h.answer_as_) { h.answer_as_ = status; }
        ~AnswerAs() { h_.answer_as_ = saved_; }
        AnswerAs(const AnswerAs&) = delete;
        AnswerAs& operator=(const AnswerAs&) = delete;

    private:
        ControlHandler& h_;
        int saved_;
    };

private:
    int answer_as_ = 0;  // AnswerAs's status, 0 for none
    void reply(Stream& s, int status, const json::Value& body);
    void emit(Stream& s, int status, const json::Value& body, bool retry_after);  // the reply's bytes
    bool require(Stream& s, Role needed, std::string_view command);
    bool mutate(Stream& s, WorkerState& ws, std::string_view path, std::function<void()>& done);
    // True when the reply comes later (the reload switches PHP pools off the workers), after which `done` runs.
    bool site_create(Stream& s, WorkerState& ws, const json::Value& body, std::string_view reason, std::function<void()> done);
    // True when the reply comes later, after which `finish` runs (an application asked first, 4.5);
    // `probed` when it was asked already.
    bool site_update(Stream& s, WorkerState& ws, std::string_view name, const json::Value& body, std::string_view reason, std::function<void()> finish,
                     bool probed = false);
    bool site_toggle(Stream& s, std::string_view name, std::string_view action, std::string_view reason, std::function<void()> done);
    void site_install(Stream& s, std::string_view name, const json::Value& body, std::string_view reason, std::function<void()> done);
    void site_copy(Stream& s, std::string_view name, const json::Value& body, std::string_view reason, std::function<void()> done);
    void site_task(Stream& s, std::string_view name, const json::Value& body, std::string_view reason, std::function<void()> done);
    // `reveal_given`: the names to reveal, from an approved change (else the GET's ?reveal=).
    void site_env_show(Stream& s, std::string_view name, std::function<void()> done, const json::Value* reveal_given = nullptr);
    // A Rails site's application service: its unit's state (viewer) or its journal (admin,
    // audited), through the helper's app_status / app_logs.
    void site_service(Stream& s, std::string_view name, bool logs, std::function<void()> done);
    // The trash (F12b): a site deleted with its files, the entries, a restore, a removal.
    void site_trash(Stream& s, std::string_view name, std::string_view what, std::function<void()> done);
    void trash_list(Stream& s, std::function<void()> done);
    // Host protection (docs/configuration.md 18): the ruleset and the jails rendered for this
    // host, and what the kernel's firewall and fail2ban do now, through the helper's
    // host_protection (read-only).
    void protection_show(Stream& s, std::function<void()> done);
    // After a change to the sites: the root lines that bring the installed host protection
    // back in step with them (the fail2ban jail file, the kept ruleset), empty when nothing
    // is installed or nothing changed for them.
    std::vector<std::string> protection_steps();
    void trash_restore(Stream& s, std::string_view entry, std::string_view what, std::function<void()> done);
    void trash_delete(Stream& s, std::string_view entry, std::string_view what, std::function<void()> done);
    void site_env_set(Stream& s, std::string_view name, const json::Value& body, std::string_view reason, std::function<void()> done);
    // A managed site's password users (2026-10-09, design section 25, step 4b): the listing (names,
    // methods, expiry, notes, locks, never a hash) and one user's change or removal, admin only,
    // audited by user name; a change the running configuration reads reloads it.
    void site_auth_users(Stream& s, std::string_view name, std::function<void()> done);
    void site_auth_user_change(Stream& s, std::string_view name, const json::Value& body, bool remove, std::string_view reason, std::function<void()> done);
    void upload_receive(Stream& s, std::string_view name, std::function<void()> done);
    json::Value uploads_list();
    bool busy(Stream& s);  // answered: a reload is under way
    // The reload of a change (docs/design-php-versions.md 6.1): with a caller that can wait, the PHP pools
    // around it off the workers (backend reload_async); without, the plain reload and the pools applied
    // after it. `then` runs on worker 0 either way.
    void reload_then(std::string must_load, ReloadOptions opts, bool can_wait, std::function<void(ReloadOutcome)> then);
    // The answer for a refused reload: `message`, the reload's error, and a preflight's problems, root's
    // lines and whether cut_requests would let it go ahead.
    static json::Value refused_reload(std::string_view message, const ReloadOutcome& o);
    // What the PHP pools went through, under `done` (the site's own pool by name and version); a full
    // phase that failed as a next step; the next steps the helper did taken out.
    void pool_report(Stream& s, const ReloadOutcome& o, std::string_view site, std::string_view what, json::Value& done, std::vector<std::string>& steps);
    void upload_delete(Stream& s, std::string_view name, std::string_view reason);
    void audit_peer(const Stream& s, std::string_view what, std::string_view result);
    // Approvals (docs/design-site-operations.md 27): a change the gate holds back is stored and
    // answered 202; GET /v1/approvals[/ID] shows them (admin); POST /v1/approvals {code, ids} checks
    // the code (the helper's approval_check, else the server's own approvers) and runs each approved
    // change through mutate, in the order queued; POST /v1/approvals/ID/reject drops one.
    // The gate, given why the change waits: nothing when it goes on, else what mutate returns, the answer given. A dry run
    // goes on and says it would wait. So does the change being approved, while what it does is what was approved: a site
    // changed meanwhile, whose newer protection it would take away, refuses it.
    std::optional<bool> gate(Stream& s, WorkerState& ws, std::string_view path, std::string_view action, const json::Value& body, std::vector<std::string> why,
                             std::function<void()>& done);
    // True when the answer comes later (a task's dry run checks the change before it is stored).
    bool queue_for_approval(Stream& s, WorkerState& ws, std::string_view path, std::string_view action, const json::Value& body, std::string_view reason,
                            std::vector<std::string> why, std::function<void()>& done);
    // Its two halves, for a change whose reason shows only in its own run (a site's binary no person approved,
    // docs/design-site-operations.md 28.10): the change as it will wait (null, answered 503, without OpenSSL),
    // and storing it with the answer that checked it (the preview made from it), answered 202.
    std::shared_ptr<control::PendingChange> pending_change(Stream& s, std::string_view path, const json::Value& body, std::string_view reason,
                                                           std::vector<std::string> why);
    void store_pending(Stream& s, const std::shared_ptr<control::PendingChange>& c, const json::Value& checked);
    // The ledger of approved binaries (control/binaries.hpp) after a site's binary ran or was installed: with `approver`,
    // the binary `b` ({path, sha256, size, identity}) becomes the site's approved one; without, only a new identity of the
    // approved checksum is noted (the same file copied again), so health compares with what is on disk.
    void remember_binary(const std::string& site, const json::Value& b, const std::string& approver, const char* how);
    void forget_binary(const std::string& site);
    // F14 (docs/design-site-operations.md 28.9): POST /v1/sites/NAME/service {action: install|start|stop|restart}, through
    // the helper's `service`; install waits for a person's code (the gate), a binary no person approved for any of them.
    void site_service_action(Stream& s, std::string_view name, const json::Value& body, std::string_view what, std::function<void()> done);
    // The site's units removed (site_delete): stopped, disabled and deleted when they are agensio's for the site; `then`
    // runs after, whatever came of it, with a note for the answer ("" when there was nothing to remove).
    void remove_units(const std::string& site, std::function<void(std::string)> then);
    std::string approval_preview(std::string_view path, const json::Value& body);
    // The preview of a change whose dry run passed: the install's or copy's answer, a site file's diff
    // (update, create), a task's argv; `reasons` gains the path's verdict for a file.
    std::string checked_preview(std::string_view path, std::string_view action, const json::Value& body, const json::Value& checked, std::vector<std::string>& reasons);
    // The site's files (F12, docs/design-site-operations.md 3, 27.6): GET /v1/sites/NAME/files (list, or
    // read with read=1), GET /v1/sites/NAME/history?path=, POST /v1/sites/NAME/file {op, ...}; every
    // change and a secret's read wait for approval (the gate). `args` is the body, or the GET's query.
    void site_files(Stream& s, std::string_view name, const json::Value& args, std::string_view what, std::function<void()> done);
    // What the person reads before approving a file change, from its dry run; `reasons` gains the
    // path's verdict when the file would run.
    std::string file_preview(const SiteConfig& site, const std::string& site_root, const json::Value& body, const json::Value& checked,
                             std::vector<std::string>& reasons);
    // Whether a read of `rel` on the site reveals a credential or database file.
    bool secret_file(std::string_view site, std::string_view rel);
    // The program an install's `body` makes the site's approved binary (a Laravel Rust or Go release into the site's
    // directory, docs/design-site-operations.md 28.10), as control::release_program says it; "" for any other install.
    std::string release_binary(std::string_view site, const json::Value& body);
    // Files found to be private keys by their first line on a read that was not approved (2026-11-04): the
    // content was withheld, and the next read of the path waits for approval like a .env's. "site\npath".
    std::set<std::string> key_files_;
    // The approval's own dry runs of a file change (design 27.3): their answers keep the file's sha256,
    // which binds the stored request to the file shown. Every other answer about a credential file goes
    // without it (the alpha.124 report: the preview carried the plain digests of the old and the new
    // .env, which confirm a guessed value offline). The weak pointer tells a stream that is gone from
    // another one at its address.
    std::map<const Stream*, std::weak_ptr<Stream>> binding_runs_;
    bool binding_run(const Stream& s) const;
    // A file operation's answer without the file's sha256 (its own, current's and replaced's).
    static json::Value without_digest(const json::Value& r);
    void approvals_get(Stream& s, std::string_view id);
    bool approvals_post(Stream& s, WorkerState& ws, std::string_view rest, const json::Value& body, std::function<void()>& done);
    void run_approved(std::shared_ptr<std::vector<std::string>> ids, std::size_t next, WorkerState& ws, std::function<void()> finished);
    // A site environment's value others could read, reported by the helper under tightened:
    // a warning in the error log too, so it outlives the answer it came in.
    void log_exposures(const json::Value& r);

    ErrorLog& log_;
    ControlBackend* backend_ = nullptr;
    LogRegistry* logs_ = nullptr;
    int audit_ = -1;
    // Sites with a task running (F13): one at a time per site. Touched on worker 0 only,
    // where the control connections and the tasks' completions live.
    std::map<std::string, std::string> running_tasks_;
    // The last task's whole output per site (up to 1 MB, as the task captured it), for
    // site_task_output: answers carry a short part (2026-09-27 report: 68 KB overflowed an
    // MCP host). Worker 0 only; gone at a restart.
    struct TaskOutput {
        std::string task, at, text;
        double total = 0;
        bool cut = false;  // the task kept less than it printed
    };
    std::map<std::string, TaskOutput> last_output_;
    // The Laravel scheduler's runs (2026-11-04, the Laravel answer): schedule_run asked every
    // minute by the site's timer (--scheduled). Kept apart from last_output_ so a deploy's task output
    // survives; worker 0, gone at a restart.
public:
    struct ScheduleRecord {
        std::size_t runs = 0, failures = 0, skipped = 0;  // since the start
        std::string last_at, last_skipped_at, last_error, last_output;  // the last run's end of output, 2 KB at most
        bool last_ok = false;
        double last_exit = -1, last_duration_ms = 0;
        // Runs whose output says a command started in background (runInBackground()), which the task
        // runner ends when schedule:run exits (the alpha.126 report, problem 4): the last such command.
        std::size_t background = 0;
        std::string background_at, background_command;
        std::time_t background_time = 0;  // health's site_schedule_background, for a day after it
    };
    // Health's view (site_schedule_failing) and site_service_status's.
    const std::map<std::string, ScheduleRecord>& schedule_records() const noexcept { return schedule_; }

private:
    std::map<std::string, ScheduleRecord> schedule_;
    std::set<std::string> scheduling_;  // a scheduled run in flight for the site: the next minute's is skipped
    // The changes waiting for a person's approval and what became of them (worker 0; gone at a
    // restart, nothing of a waiting change applied).
    control::ApprovalStore approvals_;
    // The approved change mutate runs now: set only around that synchronous call, so the gate lets
    // exactly it through and site_task can name its approver.
    const control::PendingChange* approving_ = nullptr;
    // What a dry run of a held-back change adds to its answer (needs_approval), by stream.
    std::map<const Stream*, json::Value> notes_;
    // A delete whose site's units are being removed first (F14): the note of what went, by stream, until its answer.
    std::map<const Stream*, std::string> units_removed_;
    // Without the helper the server checks codes itself, against its own approver files.
    approvers::Checker approval_checker_;
    std::vector<std::time_t> refused_codes_;  // when a code was refused, for health (the last hour kept)
    std::time_t bridge_root_seen_ = 0;        // the last request through the bridge from uid 0
};

}  // namespace agensio
