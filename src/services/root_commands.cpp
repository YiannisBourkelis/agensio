#include "services/root_commands.hpp"

#include "services/root_paths.hpp"

namespace agensio {

std::string shell_word(std::string_view word) {
    constexpr std::string_view kPlain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./=:,+@%";
    if (!word.empty() && word.find_first_not_of(kPlain) == std::string_view::npos) return std::string(word);
    std::string out = "'";
    for (const char c : word) {
        // A backslash stands outside the quotes too: between them it is only itself for sh, and an escape for fish.
        if (c == '\'' || c == '\\') out += std::string("'\\") + c + "'";
        else out += c;
    }
    return out + "'";
}

namespace {
// The word for find's -path that matches this path alone, and with `under` what is below it.
std::string path_pattern(const std::filesystem::path& path, bool under = false) {
    std::string pattern;
    for (const char c : path.string()) {
        if (c == '*' || c == '?' || c == '[' || c == '\\') pattern += '\\';
        pattern += c;
    }
    return shell_word(pattern + (under ? "/*" : ""));
}

// The end of such a command: of the folders beside the way from `top` to `below`, find looks into none. They are not the
// command's, there may be very many, and one that it cannot read would make the whole command fail after its work was done.
std::string nowhere_else(const std::filesystem::path& top, const std::filesystem::path& below) {
    std::string out = " -o";
    std::filesystem::path at = top;
    for (const auto& folder : below.parent_path()) out += " ! -path " + path_pattern(at /= folder);
    return out + " -prune";
}
}  // namespace

std::string change_command(const std::filesystem::path& path, std::string_view owner, std::string_view mode, bool tree) {
    std::filesystem::path top, below;
#ifndef _WIN32
    top = rootpath::first_loose(path, below);
#endif
    const bool group = owner.starts_with(':');
    // Neither -R nor -h follows a link; chmod has no such word, so find passes a link over.
    const std::string own = owner.empty() ? "" : std::string(group ? "chgrp " : "chown ") + (tree ? "-R " : below.empty() ? "" : "-h ") + shell_word(owner.substr(group ? 1 : 0));
    const std::string set = mode.empty() ? "" : "chmod " + std::string(tree ? "-R " : "") + std::string(mode);
    if (below.empty()) {
        const std::string what = " " + shell_word(path.string());
        return (own.empty() ? "" : own + what) + (own.empty() || set.empty() ? "" : " && ") + (set.empty() ? "" : set + what);
    }
    std::string out = "find " + shell_word(top.string()) + " -mindepth 1 -path " + path_pattern(top / below) + " ! -type l -prune";
    for (const std::string& c : {own, set})
        if (!c.empty()) out += " -execdir " + c + " {} \\;";
    return out + nowhere_else(top, below);
}

std::string layout_command(const std::filesystem::path& top, std::string_view owner) {
    std::filesystem::path from, below;
#ifndef _WIN32
    from = rootpath::first_loose(top, below);
#endif
    // find begins above `top` where somebody could put a link on the way to it; else `top` is done by itself, since some
    // finds give -execdir the wrong name for the folder they begin with.
    const std::string folders = " -type d -execdir chown -h " + shell_word(owner) + " {} + -execdir chmod 2750 {} +";
    if (!below.empty())
        return "find " + shell_word(from.string()) + " -mindepth 1 \\( -path " + path_pattern(from / below) + " -o -path " + path_pattern(from / below, true) + " \\)" + folders + nowhere_else(from, below);
    return change_command(top, owner, "2750") + " && find " + shell_word(top.string()) + " -mindepth 1" + folders;
}

}  // namespace agensio
