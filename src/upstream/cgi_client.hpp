// CGI/1.1 as an upstream exchange (phase D5): the "connection" is a process, which another process
// starts as the site's account (services/cgi_starter.hpp). It gets one end of a socketpair as its
// stdin and stdout, so the request body goes out as plain bytes (then the write side is shut to give
// it EOF) and its output comes back as a CGI head plus a body that ends with the process's exit, the
// way an HTTP close-delimited body does. Its stderr is captured for the error log. Everything else
// (pool cap and queue, timeouts, buffering, spill, streaming) is UpstreamRequest's. One process per
// request, nothing kept: legacy applications, not a fast path.
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "upstream/client.hpp"

namespace agensio {

class CgiRequest final : public UpstreamRequest {
public:
    // `socket`: where the scripts of the site's account are asked for (cgi::ask).
    CgiRequest(UpstreamPool& pool, const std::vector<UpstreamAddress>& group, const UpstreamOptions& options, std::string socket)
        : UpstreamRequest(pool, group, options), socket_(std::move(socket)) {}
    ~CgiRequest() override;

    // `env`: the CGI variables as "NAME=value" strings; `argv`: the interpreter (if any)
    // and the script; `cwd`: the script's directory. See UpstreamRequest::begin for the rest.
    void start(std::vector<std::string> env, std::vector<std::string> argv, std::string cwd, UpstreamBodyInput body,
               bool priority, Completion done) {
        env_ = std::move(env);
        argv_ = std::move(argv);
        cwd_ = std::move(cwd);
        begin(std::move(body), priority, false, std::move(done));
    }

    // After a failure to start: whether anybody answered at `socket`.
    bool asked() const noexcept { return asked_; }
    const std::string& socket() const noexcept { return socket_; }

private:
    struct Script;
    void connect() override;  // asks for the process instead of connecting a socket
    void encode_head(std::string& out) override;
    void encode_body_chunk(std::string& out, std::string_view bytes, bool) override { out.append(bytes); }
    void on_body_sent() override;  // EOF on the child's stdin
    bool decode() override;
    HeadStatus parse_head(std::string_view in, int& status, Headers& headers, std::size_t& length) override;
    bool on_eof() override;
    bool body_optional() const noexcept override { return true; }
    bool keep_alive_ok() const noexcept override { return false; }
    void on_end(bool ok) override;  // lets the script go, or ends it
    const char* kind() const noexcept override { return "cgi"; }
    std::string peer() const override { return argv_.empty() ? address().key : argv_.back(); }  // the script
    void read_stderr();
    asio::error_code take_stderr();
    void watch(const std::shared_ptr<Script>& script);

    std::vector<std::string> env_;
    std::vector<std::string> argv_;
    std::string cwd_;
    std::string socket_;
    bool asked_ = false;
#ifndef _WIN32
    std::shared_ptr<Script> script_;
    std::unique_ptr<asio::posix::stream_descriptor> stderr_;
#endif
    static constexpr std::size_t kStderrCap = 64 * 1024;
};

}  // namespace agensio
