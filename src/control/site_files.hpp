// The files of sites.d as the control plane changes them (docs/configuration.md 15): the one writer of them.
#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace agensio::control {

// One change of the site files. Each step is whole or not at all, so a full disk leaves what stood there; none writes or moves
// over a file it does not name; and undo() takes back what was done, from here and not from the .bak beside a file, which is a
// person's. A step that fails says why in `error` and has changed nothing.
class SiteFileChange {
public:
    using Path = std::filesystem::path;

    // A new site's file. Refused where a file of that name is, served or not, or a disabled one.
    bool create(const Path& file, const std::string& text, std::string& error);
    // A site's file written again; the text before stays in FILE.bak.
    bool replace(const Path& file, const std::string& text, std::string& error);
    // Refused where `to` is.
    bool move(const Path& from, const Path& to, std::string& error);
    // To `bak`, over an older one.
    bool set_aside(const Path& file, const Path& bak, std::string& error);

    // "" when everything is as it was, else what is not and where it is now.
    std::string undo();

private:
    struct Step {
        Path was, now;     // moved from `was` to `now`; the same for a file written
        bool made = false; // written where nothing was
        std::string text;  // what a file written over held
    };
    std::vector<Step> steps_;
};

// The last line of a file agensio writes: a sum of the text above it, which tells whether somebody has changed it since.
std::string with_sum(std::string text);
// A managed file that is not as agensio wrote it: an update writes it again from its first line, and the change is gone. False
// for one without the line, which a version before 0.1.0-alpha.176 wrote.
bool changed_by_hand(const std::filesystem::path& file);

}  // namespace agensio::control
