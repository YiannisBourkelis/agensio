// The process that starts CGI scripts, each as its site's account (docs/design-cgi.md; RFC 3875 9.5: a script must not
// be able to interfere with the server, its configuration or its log files).
//
// It is agensio's own program started afresh (`agensio cgi-starter`), so it holds none of the server's memory: no key, no
// configuration, no connection. A server started as root starts it as root; its accounts are on its command line, given once
// and never changed: another list is another process. It has one listening socket for each account, in a folder that only
// the server's account can enter, and does four things: accepts, forks, waits for scripts to end, and ends those whose
// asker has gone. **Rule: as root it reads nothing that comes over these sockets.** The fork becomes the site's account
// for good before it reads the first byte. A server not started as root has the same process without the change of
// account: its scripts run as the server's own.
#pragma once

#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"
#ifndef _WIN32
#include "services/root_paths.hpp"
#endif

namespace agensio::cgi {

// The folder of the sockets, chosen once when a server is made: <state_dir>/.server/cgi as root, else a folder of the
// server's own in $TMPDIR or /tmp, which goes with it.
std::string folder(const Config& cfg);
// The site's socket in it: its account, with its group when it names one.
std::string socket_name(const SiteConfig& site);
// Whether `fresh` has CGI scripts of an account that `running` has none of.
bool adds_account(const Config& running, const Config& fresh);

// ---- the worker's side ----
// Asks the process behind `socket` for one script: `io` becomes its input and output, `errors` its error output. The
// connection, not blocking, or -1 with errno. What it says: the errno of a script that could not be started, four bytes,
// if any, then its end when the script has ended. Closing it before ends the script and all it started.
int ask(const std::string& socket, int io, int errors) noexcept;
// What the script's side of `io` is sent before the request's body: where it runs, its arguments, its variables.
void encode_script(std::string& out, std::string_view cwd, const std::vector<std::string>& argv, const std::vector<std::string>& env);
struct Script {
    const char* cwd = nullptr;
    std::vector<char*> argv, env;  // into the text, each list ended by a null
};
// Reads it back from the text behind its length; false: not one.
bool parse_script(std::string& text, Script& out);
inline constexpr std::size_t kScriptHead = 4;             // the length in front, in the machine's order
inline constexpr std::size_t kScriptMax = 4 * 1024 * 1024;  // beyond it: "Argument list too long", execve's own answer

// ---- the launcher's side: the root helper, or the server where there is none ----
class Starter {
public:
    // Starts the process for the accounts of the configuration's CGI sites, or for others when they changed: the new one
    // takes the sockets over, the old one ends with its last script. Of the accounts it had, those of `stay` (socket_name)
    // stay beside them; null: all of them, for a reload whose configuration is not served yet. False: `why`, and the one
    // before stays. `said`: what was done, "" for nothing.
    bool apply(const Config& cfg, const std::string& folder, const std::set<std::string>* stay, std::string& said, std::string& why);
    bool serves(const SiteConfig& site) const { return accounts_.contains(socket_name(site)); }

private:
#ifndef _WIN32
    struct Process {
        long pid = 0;
        rootpath::Fd line;  // its end is the process's: closed, by whatever way the launcher goes, it ends its scripts and itself
    };
    static bool ended(const Process& p) noexcept;
    static bool launch(std::vector<std::string> args, Process& out, std::string& why);
    Process now_;
    std::vector<Process> finishing_;
    bool failed_ = false;  // the last start did
#endif
    std::map<std::string, std::string> accounts_;  // the socket's name, and the account as the process is told it
};

// `agensio cgi-starter FOLDER GID ACCOUNT...`, started by launch() alone.
int starter_main(int argc, char** argv);

}  // namespace agensio::cgi
