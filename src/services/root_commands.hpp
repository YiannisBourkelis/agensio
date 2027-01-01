// The commands agensio gives root to run, in health, in `agensio -t`, in the answers of the control plane: written here, so
// that no name in them is more than a name (docs/security-findings.md K12). A site's account chooses the names of its own
// folders, and root pastes the line that health prints for them.
#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace agensio {

// One word of a shell command, quoted where it has to be.
std::string shell_word(std::string_view word);

// The command that gives what stands at `path` this owner ("web1", "web1:agensio", ":agensio" for the group alone; empty: it
// stays) and this mode (as chmod takes it; empty: it stays); with `tree` everything below it too. Where an account other than
// root could put a link on the way, `find` walks from the first folder it cannot replace to `path`, looks into no other
// folder, and changes what it finds there, nothing where a link is. (find's -execdir is GNU's and the BSDs'; BusyBox has
// none: docs/install.md 2.)
std::string change_command(const std::filesystem::path& path, std::string_view owner, std::string_view mode, bool tree = false);

// The same for every folder at and below `top`, the files as they are: what a site's directories need (2750, the server's group).
std::string layout_command(const std::filesystem::path& top, std::string_view owner);

}  // namespace agensio
