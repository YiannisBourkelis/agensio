// site-install (F9): puts an application's files into an empty site directory, as the
// account that owns that directory, from an https URL or an uploaded archive. `execute`
// is the whole job and runs wherever the caller can already be that account: in a child
// of the root provisioning helper after a privilege drop, or on a thread of a server that
// runs sites under its own account. Every rule the archive extractor and the downloader
// enforce applies; on any failure what was extracted is removed again, so the directory
// is either empty or complete. Pure helpers (`valid_upload_name`, `valid_sha256`) are
// unit tested; `tests/install.sh` runs the whole thing as real users.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <string>
#include <vector>

#include "services/json.hpp"

namespace agensio::install {

struct Request {
    std::string site_root;    // the site's directory, owned by the executing account: the walk to the target starts here
    std::string target;       // site_root itself or a directory below it: must be empty, or missing with create_path
    bool create_path = false; // create the missing directories from site_root down to the target, as the executing account
    bool dry_run = false;     // run every check, create nothing, download nothing; report would_create
    std::vector<std::string> secrets;  // credential files relative to site_root (secret_paths): made 0600 after extraction, self-checked
    std::string url;          // https source, or ""
    int upload_fd = -1;       // an open descriptor of the uploaded archive, or -1
    std::string upload_name;  // for messages
    std::string sha256;       // expected digest (hex) or ""
    int strip = -1;           // -1 auto (unwrap a single top directory), 0 never, 1 always
    bool allow_private = false;
    std::uint64_t max_download = 1ull << 30;
    std::string ca_file;
    // The Ruby [control] runtimes gives, resolved and checked by the caller (trusted_program),
    // or "": when the installed tree pins a version (.ruby-version), it is asked for its own
    // (`ruby -e 'print RUBY_VERSION'`, as the executing account) and facts carries both.
    std::string ruby;
    // The node of [control] runtimes, likewise: asked for its version when package.json names
    // engines.node (2026-09-28).
    std::string node;
    // The site's PHP (docs/design-php-versions.md 7), filled by the caller from the version's own
    // php-fpm: for an install into site_root, what the release declares (composer.json, WordPress's
    // version.php) and the preset's table are judged against it after extraction; a release it
    // cannot run (outside its range, a required extension missing) is taken out again unless
    // ignore_requirements, and facts.php says what was judged. Nothing judged without php_version.
    // A Laravel Rust or Laravel Go release into site_root (docs/design-site-operations.md 28.6): the preset, and the
    // site's entry when it names one. After extraction the binary is found (the entry, else Go's app, else the one
    // ELF program at the top or in target/release/), checked as a task would run it (sitebinary::open_binary) and
    // hashed; one for another machine, or none at all, takes the release out again. facts then carry `binary`
    // ({path, entry, sha256, size, machine, identity}), `frontend_built`, `views` (Rust), `storage_created`,
    // `dotenv_app_key`.
    std::string binary_app;
    std::string entry;
    std::string php_app;
    std::string php_version;  // the exact version the site's php-fpm runs ("8.4.24")
    std::vector<std::string> php_modules;
    bool php_modules_known = false;
    bool ignore_requirements = false;
};

// {"ok": bool, "error"?, "as", "files", "directories", "bytes", "downloaded", "sha256", "unwrapped"?,
//  "created": [{"path", "owner", "mode"}], "secured": [paths made 0600], and for an install
//  into site_root itself "facts": {"gemfile", "credentials" (Rails'), "ruby_version"?,
//  "runtime_ruby"? (what req.ruby says it is) | "runtime_ruby_error"?, "php"?: what the release
//  declares and how the site's PHP meets it}};
//  a dry run answers {"ok", "dry_run": true, "as", "would_create": [...]}.
// The walk from site_root to the target opens every component without following symlinks
// and requires each existing one to belong to the executing account; a refusal at any
// point removes what this call created.
json::Value execute(const Request& req);

// site-copy (F9b): one regular file of a site copied to another path of the same site, as
// the executing account. `from` and `to` are cleaned relative paths (archive::clean_path)
// below site_root; both are reached by the same walk as an install (no symlink on any
// component, every component the account's). The destination's parent must exist, the
// destination must not, unless `overwrite`; the new file gets the parent's pattern
// (a 2750 directory gives 0640, the execute bits when the source has them). Written to a
// temporary name and linked or renamed into place, so a failure leaves nothing.
struct CopyRequest {
    std::string site_root;
    std::string from, to;
    bool overwrite = false;
    bool dry_run = false;
    std::vector<std::string> secrets;  // as in Request: a destination among them is created 0600
    std::uint64_t max_bytes = 512ull << 20;
};

// {"ok", "error"?, "as", "from", "to", "bytes", "mode", "replaced"?: {"bytes", "mtime"}};
// a dry run answers {"ok", "dry_run": true, "as", "from", "to", "would_replace"?}.
json::Value copy_file(const CopyRequest& req);

#ifndef _WIN32
// The walk every write into a site uses (F9, F9b, F12): the directory `rel` (cleaned, "" for the root
// itself) below an open site root, component by component, each opened O_NOFOLLOW | O_DIRECTORY and
// required to be the executing account's (walk_dirs) or `owner`'s (walk_dirs_owned, root's walk to a
// site account's path for the history); its descriptor, or -1 with `error`, `missing` set when a
// component does not exist.
int walk_dirs(int root_fd, const std::string& root_path, const std::string& rel, std::string& error, bool& missing);
// A Laravel Rust or Laravel Go release extracted under `dir_fd` (its path `root`), as the executing account: its binary
// (`entry`, or a guess), checked and hashed (sitebinary), and what else its guide puts on the server. The facts, or
// `refused` set when the release cannot run here (no program, one for another machine, a link, no execute bit).
json::Value binary_release(int dir_fd, const std::string& root, const std::string& app, const std::string& entry, std::string& refused);
int walk_dirs_owned(int root_fd, const std::string& root_path, const std::string& rel, uid_t owner, std::string& error, bool& missing);
// "a/b/c" into "a/b" and "c"; "c" into "" and "c".
void split_leaf(const std::string& rel, std::string& dir, std::string& leaf);
// The executing account's name, and a mode as 0640, for answers.
std::string executing_account();
std::string mode_string(unsigned mode);
#endif

// One path segment: letters, digits, ".", "_", "-", not starting with a dot, at most 128 bytes.
bool valid_upload_name(std::string_view name) noexcept;
// 64 hex digits (any case).
bool valid_sha256(std::string_view hex) noexcept;
// Whether `version` (20.19.2, v20.19.2) satisfies an npm engines range: ">= 20.4.0", "^18 || ^20",
// "20.x", ">=18 <23", "~20.4", "*". `known` is false for a form this does not read (a hyphen
// range, a pre-release tag), and the answer then means nothing.
bool node_range_matches(std::string_view range, std::string_view version, bool& known);
// Whether an .htaccess denies its whole directory to the web: a `Require all denied` or `Deny
// from all` outside any <Files>, <FilesMatch>, <Location>, <Directory> or <Limit> block (inside
// one it means those files, not the directory); <IfModule> and <IfVersion> are looked through,
// since both Apache versions of the rule sit in them (Kanboard's data/.htaccess, 2026-10-01).
bool htaccess_denies_all(std::string_view text) noexcept;
// What the installed tree says about itself (the install answer's `facts`): the manifests
// found, the runtime an application pins against the one installed, the entry a Node
// application starts, and `htaccess_denied`, the directories whose own .htaccess denies them
// whole (three levels deep, a parent covering its children). Exposed for the unit tests.
json::Value app_facts(int dir_fd, const std::string& ruby, const std::string& node);
// What package.json's scripts or main say node runs (the start script "node server/server.js",
// or one level of "npm run NAME" to it; else main), as a relative path check_entry accepts; "".
std::string guess_node_entry(const json::Value& package_json);

}  // namespace agensio::install
