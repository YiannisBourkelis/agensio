#include "upstream/cgi_client.hpp"

#include "services/cgi_starter.hpp"
#include "upstream/fcgi.hpp"

#include <cerrno>
#include <chrono>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "services/root_paths.hpp"
#endif

namespace agensio {

// The connection to the process that started the script: open while the script runs; closed before,
// that process ends the script and everything it started. The read that waits for its end holds it.
#ifndef _WIN32
struct CgiRequest::Script {
    explicit Script(asio::io_context& ctx) : line(ctx), limit(ctx) {}
    asio::posix::stream_descriptor line;
    asio::steady_timer limit;  // how long the script may go on once its answer is over
    int error = 0;             // why it could not be started
    bool ended = false;
};
#endif

CgiRequest::~CgiRequest() { on_end(false); }

// What the process that starts the script reads first, on the script's own input; the body follows.
void CgiRequest::encode_head(std::string& out) {
    cgi::encode_script(out, cwd_, argv_, env_);
    env_ = {};
}

// A socketpair for stdin and stdout and a pipe for stderr, handed to the process that starts scripts
// as the site's account; this side of the pair becomes the exchange's connection (a unix stream
// socket, so the base class reads and writes it like any upstream).
void CgiRequest::connect() {
#ifdef _WIN32
    fail(UpstreamFailure::connect_error, std::error_code(asio::error::operation_not_supported));
#else
    using rootpath::Fd;
    int io[2] = {-1, -1}, errors[2] = {-1, -1};
    const bool made = ::socketpair(AF_UNIX, SOCK_STREAM, 0, io) == 0 && ::pipe(errors) == 0;
    int e = errno;
    Fd ours(io[0]), theirs(io[1]), errors_in(errors[0]), errors_out(errors[1]);
    asio::error_code ec;
    auto script = std::make_shared<Script>(pool_.context());
    if (made) {
        for (const int fd : {io[0], io[1], errors[0], errors[1]}) ::fcntl(fd, F_SETFD, FD_CLOEXEC);
        Fd line(cgi::ask(socket_, theirs.get(), errors_out.get()));
        e = errno;
        if (line) {
            asked_ = true;
            e = 0;
            script->line.assign(line.get(), ec);
            if (!ec) line.release();
        }
    }
    if (e != 0) {
        fail(UpstreamFailure::connect_error, std::error_code(e, std::generic_category()));
        return;
    }
    if (!ec) conn_->socket.assign(asio::generic::stream_protocol(AF_UNIX, 0), ours.get(), ec);
    if (!ec) ours.release();
    stderr_ = std::make_unique<asio::posix::stream_descriptor>(pool_.context());
    if (!ec) stderr_->assign(errors_in.get(), ec);
    if (!ec) errors_in.release();
    if (!ec) stderr_->non_blocking(true, ec);
    if (ec) {
        fail(UpstreamFailure::connect_error, ec);
        return;
    }
    conn_->socket.non_blocking(true, ec);
    script_ = script;
    watch(script);
    read_stderr();
    connected();
#endif
}

// The script has ended, or could not be started. What it wrote waits in the socket and is read; what a job it
// left behind may still write is not the answer's, so the output ends here although that job holds it open. Only
// Linux keeps what waits: elsewhere the answer ends when the job does, as everywhere before 0.1.0-alpha.176.
void CgiRequest::watch(const std::shared_ptr<Script>& script) {
#ifndef _WIN32
    script->line.async_read_some(asio::buffer(&script->error, sizeof script->error),
                                 [script, weak = weak_from_this()](const asio::error_code&, std::size_t) {
                                     script->ended = true;
                                     script->limit.cancel();
#ifdef __linux__
                                     const auto self = std::static_pointer_cast<CgiRequest>(weak.lock());
                                     asio::error_code ignored;
                                     if (self && self->script_ == script && self->conn_)
                                         self->conn_->sock().shutdown(asio::socket_base::shutdown_receive, ignored);
#endif
                                 });
#else
    (void)script;
#endif
}

// Only waits here: what is read is read by take_stderr alone, so that on_end finds all that is left in the pipe.
void CgiRequest::read_stderr() {
#ifndef _WIN32
    stderr_->async_wait(asio::posix::stream_descriptor::wait_read,
                        [self = std::static_pointer_cast<CgiRequest>(shared_from_this())](const asio::error_code& ec) {
                            if (ec || !self->stderr_) return;
                            if (const auto e = self->take_stderr(); !e || e == asio::error::would_block) self->read_stderr();
                        });
#endif
}

// Up to 4 KB of the script's error output, dropped above the cap. would_block: there is none now; eof: no more.
asio::error_code CgiRequest::take_stderr() {
    asio::error_code ec;
#ifndef _WIN32
    char buf[4096];
    const std::size_t n = stderr_->read_some(asio::buffer(buf), ec);
    result_.stderr_text.append(buf, std::min(n, kStderrCap - result_.stderr_text.size()));
#endif
    return ec;
}

// The body went out: shut the write side so the script sees EOF on stdin.
void CgiRequest::on_body_sent() {
#ifndef _WIN32
    asio::error_code ec;
    conn_->sock().shutdown(asio::socket_base::shutdown_send, ec);
#endif
}

UpstreamRequest::HeadStatus CgiRequest::parse_head(std::string_view in, int& status, Headers& headers,
                                                    std::size_t& length) {
    fcgi::CgiHeadInfo head;
    const auto hs = fcgi::parse_cgi_head(in, head, headers);
    if (hs == fcgi::HeadStatus::incomplete) return HeadStatus::incomplete;
    status = head.status;
    if (hs == fcgi::HeadStatus::error) return HeadStatus::error;
    length = head.length;
    return HeadStatus::complete;
}

// The head, then everything until the process closes its stdout is body.
bool CgiRequest::decode() {
    std::string_view in(conn_->in.data(), conn_->in_len);
    if (in.empty()) return true;
    if (!head_done()) {
        std::size_t used = 0;
        const HeadStatus hs = feed_head(in, used);
        if (hs == HeadStatus::error) return false;
        consume(used);
        if (hs == HeadStatus::incomplete) return true;
        in = std::string_view(conn_->in.data(), conn_->in_len);
    }
    if (!store_body(in)) return false;
    consume(in.size());
    return true;
}

bool CgiRequest::on_eof() {
    if (!head_done()) {
#ifndef _WIN32
        // Why it could not be started was written before its output ended; the read for it may not have run yet.
        if (script_ && !script_->ended) (void)!::recv(script_->line.native_handle(), &script_->error, sizeof script_->error, MSG_DONTWAIT);
        if (script_ && script_->error != 0) {
            fail(UpstreamFailure::connect_error, std::error_code(script_->error, std::generic_category()));
            return true;
        }
#endif
        return false;  // exited without a head: closed_early, logged with its stderr
    }
    finish();
    return true;
}

// A script that has not ended by itself (a timeout, the client gone) is ended, with what it started. One that
// closed its output and works on has ten seconds for it; a job it left behind when it ended goes on.
void CgiRequest::on_end(bool ok) {
#ifndef _WIN32
    // The last words of a script and its end come together, and its end may be seen first.
    while (stderr_ && result_.stderr_text.size() < kStderrCap && !take_stderr()) {}
    stderr_.reset();
    const auto script = std::move(script_);
    if (!script || script->ended) return;
    asio::error_code ignored;
    if (!ok) {
        script->line.close(ignored);
        return;
    }
    script->limit.expires_after(std::chrono::seconds(10));
    script->limit.async_wait([script](const asio::error_code& ec) {
        asio::error_code failed;
        if (!ec) script->line.close(failed);
    });
#else
    (void)ok;
#endif
}

}  // namespace agensio
