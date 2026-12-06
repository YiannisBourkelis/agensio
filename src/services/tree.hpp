// Removing a directory tree below a descriptor, whatever its depth: the root helper's trash and
// the site's files and history as their account (the memory-safety review of 2026-11-19, M18).
// POSIX; on Windows nothing is removed.
#pragma once

#include <cstddef>
#include <string>

namespace agensio::tree {

// The directories a removal holds open at once.
inline constexpr std::size_t kHeld = 64;

// Removes dir_fd/name whatever it is (a file, a link, a directory with everything in it), never
// following a symbolic link and never leaving the tree: each directory is entered through its own
// descriptor below the one before (O_NOFOLLOW), emptied, then removed. Any depth, with no recursion
// and at most kHeld directories open: a directory found below the last one held is moved up into
// the tree's top directory (renameat between the two descriptors) and emptied from there. Until
// 0.1.0-alpha.158 the root helper's walk took a stack frame and an open directory a level, and a
// tree a site's account made 50,000 levels deep ended the helper at the trash's expiry; the two
// walks as the account refused one deeper than 256. A name already gone counts as removed; `why`
// names the first failure.
bool remove(int dir_fd, const std::string& name, std::string& why);

}  // namespace agensio::tree
