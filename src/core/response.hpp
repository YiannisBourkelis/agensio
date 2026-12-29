// What a handler produces. The HTTP/1 writer turns it into bytes; HTTP/2 and HTTP/3
// writers will turn it into frames. Nothing here is protocol text except the optional
// prebuilt header block, which is the cache's zero-concatenation fast path for HTTP/1.
#pragma once

#include <string>
#include <string_view>

#include "cache.hpp"
#include "core/body.hpp"
#include "core/headers.hpp"
#include "core/held_bytes.hpp"
#include "file.hpp"

namespace agensio {

struct Response {
    int status = 200;

    // Optional serialized "Name: value\r\n..." block prepared ahead of time (cache entries,
    // error pages). If `prebuilt_terminated` it already ends with the blank line, so the
    // writer can send it untouched when there are no extra fields.
    std::string_view prebuilt_headers;
    bool prebuilt_terminated = false;
    // The same fields as an HPACK block (cache entries, error pages: built once, copied
    // per response by the HTTP/2 writer). Empty: the HTTP/2 writer encodes the text block.
    // The block is the tail: the fields the HTTP/2 encoder sends through its dynamic
    // table go beside it (content_type, content_encoding, vary; design 6.2.1).
    std::string_view prebuilt_h2;
    std::string_view prebuilt_h3;       // the same tail as a QPACK section over the static table (HTTP/3)
    // The listener's alt-svc (design-http3 7.4): the value for HTTP/2's encoder, the
    // prebuilt "alt-svc: ...\r\n" line for HTTP/1; empty on listeners without h3.
    std::string_view alt_svc, alt_svc_line;
    std::string_view content_type;      // with prebuilt_h2: the representation's type
    std::string_view content_encoding;  // with prebuilt_h2: "br" / "gzip" for a twin, else empty
    bool vary = false;                  // with prebuilt_h2: Vary: Accept-Encoding

    // Per-request fields (Connection, Location, Allow, ETag on a 304, ...). Values must
    // outlive the response: static text, or views into `entry`.
    Headers headers;

    Body body;
    bool keep_alive = true;
    bool head = false;  // HEAD request: headers only, body length still declared
    const char* upstream = nullptr;  // upstream outcome for the access log ("ok", "read_timeout", ...), static text
    // A 101 from a proxied origin: after this head the connection tunnels bytes between the
    // client and the origin (the handler's exchange holds the origin connection).
    bool upgrade = false;
    std::uint32_t tunnel_timeout_s = 0;  // idle limit for the tunnel, 0 = none
    std::uint32_t tunnel_send_ms = 0;    // how long a side of the tunnel may take nothing of a waiting write (proxy.send_timeout), 0 = no limit
    // The site's [[site.response_headers]] (core/response_fields.hpp): an application's answer
    // decided in the upstream loop, so no writer applies them again; and a text block of agensio's
    // own that holds fields of its own (no-store, Retry-After), which the rules leave standing.
    bool fields_decided = false;
    bool own_fields = false;
    // A file still being written (handlers/static.hpp file_settled, 2026-10-22): served once, uncached,
    // with Cache-Control: no-store, which no rule's cache field replaces.
    bool unsettled_file = false;

    // Resources the views above may point into.
    EntryPtr entry;
    File owned_file;
    std::string scratch;  // owned text built per response (capacity retained); views may point here
    std::string buffer;   // owned body bytes (buffered upstream responses)
    HeldBytes held;       // buffer's share of the worker's memory for waiting answers: none for one up to 64 KB

    void reset() {
        status = 200;
        prebuilt_headers = {};
        prebuilt_terminated = false;
        prebuilt_h2 = {};
        prebuilt_h3 = {};
        alt_svc = alt_svc_line = {};
        content_type = content_encoding = {};
        vary = false;
        headers.clear();
        body = NoBody{};
        keep_alive = true;
        head = false;
        upstream = nullptr;
        upgrade = false;
        tunnel_timeout_s = 0;
        tunnel_send_ms = 0;
        fields_decided = false;
        own_fields = false;
        unsettled_file = false;
        entry.reset();
        owned_file.close();
        scratch.clear();
        // A buffered answer's bytes go with the answer. Kept, the block stayed with the connection
        // until its next buffered answer replaced it (0.1.0-alpha.147: the largest part of what a
        // busy connection held between its requests). A small one is kept for what appends to it.
        if (buffer.capacity() > kKeepBuffer) {
            std::string().swap(buffer);
            held.drop();
        } else {
            buffer.clear();
        }
    }
    static constexpr std::size_t kKeepBuffer = 4096;
    static_assert(kKeepBuffer <= HeldBytes::kSmall);  // a counted answer is freed above, and its count with it
};

}  // namespace agensio
