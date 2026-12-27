// Request-target decoding and normalisation.
#pragma once

#include <string>
#include <string_view>

namespace agensio {

// Turns the request-target (e.g. "/a/%20b/../c?x=1") into a safe absolute path
// ("/a/c"): strips the query, percent-decodes, collapses "." and ".." and repeated
// slashes, preserves a trailing slash. Returns false if the target is invalid:
// does not start with '/', bad percent escape, contains control characters or NUL,
// or tries to climb above the root. `out` is reused; capacity is kept between calls.
// `encoded_separator`, when given, is set when a percent escape decoded to '/' or '\\'
// (%2F, %5C): the request spelled a separator the client did not write as one, so a
// handler that resolves paths on the filesystem answers 404 (Apache's AllowEncodedSlashes
// Off; nginx hands %2F to an origin undecoded), while a proxied application receives the
// raw target and decides itself (2026-10-02 alpha.45 report: /x%2F..%2Fwp-login.php
// reached the file). Cleared on entry, set only inside the escape branch.
// `dot_segment`, when given, is set when the target held a "." or ".." segment in any spelling (%2e%2e, ..%2f):
// `out` is where it leads. An application that resolves the target itself may come out somewhere else (one that
// takes "a%2Fb" for a single name goes one folder further up), so the proxy sends it `out`. Cleared on entry.
// `dot_parameter`, when given, is set when a segment is "." or ".." with a parameter ("..;", ".;a=b", escaped or
// not). To this server that is a name like any other (RFC 3986 3.3: what a ';' means is up to whoever resolves
// the address); an application that drops parameters goes a folder up there. Cleared on entry.
//
// The one reader of an address a visitor sends: every rule of a site (locations, [[site.access]], [[site.auth]],
// `refuse`, redirects) judges its result (WorkerState::path), so whatever acts on that address, or hands it to
// another program, takes the result too and never reads the target a second way. Two readings of one address are
// how a protected path is reached by another spelling.
bool normalize_target(std::string_view target, std::string& out, bool* encoded_separator = nullptr, bool* dot_segment = nullptr,
                      bool* dot_parameter = nullptr);

// True if any path segment starts with '.', i.e. a dotfile or dot-directory (".env",
// "/.git/config", "/a/.hidden/b"), except a first segment that is exactly ".well-known": public by
// definition (RFC 8615: security.txt, app links, a webroot client's ACME challenge; alpha.70). A dot
// segment below it, or a .well-known further down, is hidden. Input is a normalised path.
bool has_hidden_segment(std::string_view path) noexcept;

// Windows filesystem rules, applied to a normalised path when the server runs on
// Windows (exposed for tests on every platform): backslashes are separators and are
// rejected, ':' is rejected (drive letters, NTFS alternate data streams), segments
// ending in '.' or ' ' are rejected (the filesystem strips them), and reserved device
// names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, with or without extension) are rejected.
// Returns false if the path violates any rule.
bool windows_path_ok(std::string_view path) noexcept;

}  // namespace agensio
