// Benchmark upstream for phase D (roadmap D0): an HTTP/1.1 origin that answers as fast as
// a proxy can ask, so a proxy in front of it is the bottleneck and its CPU per request is
// what a run measures. Deliberately shares no code with agensio. Modes by path:
//   /json           small JSON body
//   /big            a large JSON body (-b bytes, default 100 KB): buffering and body copies
//   /page           a 32 KB HTML page of varied markup (text/html): what a response compressor
//                   works on per request (the -C rows of bench/ab.sh)
//   /pages          512 KB of the same markup, past agensio's 256 KB whole-answer limit: an answer
//                   compressed in pieces as it is sent (step 6 of docs/design-compression.md)
//   /slow?ms=N      the JSON answer after N ms: a working application, connection pools
//   /chunked        the JSON body in three chunks: the proxy's chunked decoder
//   /close          the JSON answer with Connection: close: reconnects
//   /echo           the request body back (Content-Type: application/octet-stream): body forwarding
//   /headers        the request head back as text/plain: what the proxy forwarded
//   /tunnel         with an Upgrade field: 101 with the same Upgrade value, then every byte
//                   echoed back until the client closes (a WebSocket-shaped tunnel without
//                   the framing); "?ms=N" sends the 101 after N ms; other paths ignore Upgrade
//                   like an application would
//   /redirect       302 to http://127.0.0.1:<port>/json with X-Powered-By: redirect and hide rules
//   .../to-landing  302 to http://127.0.0.1:<port>/.../landing: the path the origin was asked kept,
//                   as an application builds its redirects (a proxy's Location rewrite)
//   /host-redirect  302 to http://<the Host it was sent>/json (https:// with ?https): an application
//                   building its absolute redirects from Host (a proxy's rewrite of the name it gave)
//   /stats          {"connections":N,"requests":M} accepted so far: proves pool reuse
// Build: target agensio_upstream. Run: agensio_upstream [-p 9100] [-w 1] [-b 102400] [-a 127.0.0.1].
// -a 0.0.0.0 answers on every address of 127.0.0.0/8, so one process stands for thousands of
// origins, each its own address (bench/pingora/run.sh, the many-origins rows).
#include <asio.hpp>

#include <atomic>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

std::atomic<std::uint64_t> g_connections{0};
std::atomic<std::uint64_t> g_requests{0};
std::string g_big;
std::string g_page;  // /page: 32 KB of HTML, each paragraph its own, as a CMS page compresses
std::string g_pages;  // /pages: 512 KB of such HTML
unsigned g_port = 9100;

constexpr std::string_view kJson = R"({"ok":true,"service":"upstream"})";

std::string head(std::string_view content_length, bool close, bool chunked = false, std::string_view type = "application/json") {
    std::string h = "HTTP/1.1 200 OK\r\nServer: upstream\r\nX-Upstream-Port: " + std::to_string(g_port) +
                    "\r\nContent-Type: " + std::string(type) + "\r\n";
    if (chunked) h += "Transfer-Encoding: chunked\r\n";
    else h += "Content-Length: " + std::string(content_length) + "\r\n";
    if (close) h += "Connection: close\r\n";
    return h + "\r\n";
}

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false;
    return true;
}

class Connection : public std::enable_shared_from_this<Connection> {
public:
    explicit Connection(asio::ip::tcp::socket s) : socket_(std::move(s)), timer_(socket_.get_executor()) {
        buf_.resize(16 * 1024);
    }
    void start() {
        asio::error_code ec;
        socket_.set_option(asio::ip::tcp::no_delay(true), ec);
        read();
    }

private:
    void read() {
        if (len_ == buf_.size()) return close();  // head too large
        auto self = shared_from_this();
        socket_.async_read_some(asio::buffer(buf_.data() + len_, buf_.size() - len_),
                                [self](const asio::error_code& ec, std::size_t n) {
                                    if (ec) return self->close();
                                    self->len_ += n;
                                    self->process();
                                });
    }

    // One request at a time; leftover bytes (pipelining) stay for the next round.
    void process() {
        const std::string_view in(buf_.data(), len_);
        const std::size_t end = in.find("\r\n\r\n");
        if (end == std::string_view::npos) return read();
        const std::string_view request = in.substr(0, end + 4);
        std::string_view target = request.substr(request.find(' ') + 1);
        target = target.substr(0, target.find(' '));
        bool close = false;
        std::size_t body = 0;
        std::size_t pos = request.find("\r\n") + 2;
        while (pos < request.size() - 2) {
            const std::size_t eol = request.find("\r\n", pos);
            const std::string_view line = request.substr(pos, eol - pos);
            const std::size_t colon = line.find(':');
            if (colon != std::string_view::npos) {
                const std::string_view name = line.substr(0, colon);
                std::string_view value = line.substr(colon + 1);
                while (!value.empty() && value.front() == ' ') value.remove_prefix(1);
                if (iequals(name, "connection") && iequals(value, "close")) close = true;
                if (iequals(name, "content-length")) std::from_chars(value.data(), value.data() + value.size(), body);
            }
            pos = eol + 2;
        }
        consumed_ = request.size();
        if (target.substr(0, target.find('?')) == "/tunnel") {
            std::size_t p2 = request.find("\r\n") + 2;
            while (p2 < request.size() - 2) {
                const std::size_t eol = request.find("\r\n", p2);
                const std::string_view line = request.substr(p2, eol - p2);
                if (line.size() > 8 && iequals(line.substr(0, 8), "upgrade:")) {
                    std::string_view proto = line.substr(8);
                    while (!proto.empty() && proto.front() == ' ') proto.remove_prefix(1);
                    g_requests.fetch_add(1, std::memory_order_relaxed);
                    head_ = "HTTP/1.1 101 Switching Protocols\r\nServer: upstream\r\nUpgrade: " + std::string(proto) +
                            "\r\nConnection: Upgrade\r\n\r\n";
                    tunnel_ = true;
                    // Bytes that came with the head are echoed right behind the 101.
                    echo_.assign(buf_.data() + consumed_, len_ - consumed_);
                    len_ = consumed_ = 0;
                    // "/tunnel?ms=N": the 101 after N ms, a tunnel that begins late (a proxy in front
                    // has had the time to watch its client meanwhile).
                    unsigned ms = 0;
                    if (const std::size_t q = target.find("ms="); q != std::string_view::npos)
                        std::from_chars(target.data() + q + 3, target.data() + target.size(), ms);
                    if (ms == 0) return write(echo_, false);
                    auto self = shared_from_this();
                    timer_.expires_after(std::chrono::milliseconds(ms));
                    timer_.async_wait([self](const asio::error_code& ec) {
                        if (!ec) self->write(self->echo_, false);
                    });
                    return;
                }
                p2 = eol + 2;
            }
        }
        bool chunked = false;
        {
            std::size_t p2 = request.find("\r\n") + 2;
            while (p2 < request.size() - 2) {
                const std::size_t eol = request.find("\r\n", p2);
                const std::string_view line = request.substr(p2, eol - p2);
                if (line.size() > 18 && iequals(line.substr(0, 18), "transfer-encoding:") &&
                    line.find("chunked") != std::string_view::npos)
                    chunked = true;
                p2 = eol + 2;
            }
        }
        if (target.substr(0, target.find('?')) == "/echo" && chunked) {
            // Chunked request body: decode what is here, read the rest.
            echo_.clear();
            echo_close_ = close;
            echo_chunked_ = true;
            chunk_left_ = 0;
            chunk_done_ = false;
            decode_chunks();
            if (chunk_done_) return send_echo(close);
            return read_echo_chunked();
        }
        if (target.substr(0, target.find('?')) == "/echo") {
            // Keep the body: wait for all of it, then send it back.
            const std::size_t have = len_ - consumed_;
            if (have < body) {
                echo_want_ = body;
                echo_close_ = close;
                echo_.assign(buf_.data() + consumed_, have);
                consumed_ = len_;
                return read_echo();
            }
            echo_.assign(buf_.data() + consumed_, body);
            consumed_ += body;
            return send_echo(close);
        }
        // Any other request body is not part of the benchmark; skip it (it arrived with the
        // head or will be read and dropped before the next request).
        if (body > 0) {
            const std::size_t have = len_ - consumed_;
            if (have < body) {
                skip_ = body - have;
                consumed_ = len_;
            } else {
                consumed_ += body;
            }
        }
        if (target.substr(0, target.find('?')) == "/host-redirect") {
            g_requests.fetch_add(1, std::memory_order_relaxed);
            std::string host;
            for (std::size_t at = request.find("\r\n"); at != std::string_view::npos && host.empty(); at = request.find("\r\n", at + 2)) {
                const std::size_t end = request.find("\r\n", at + 2);
                const std::string_view line = request.substr(at + 2, end == std::string_view::npos ? std::string_view::npos : end - at - 2);
                if (line.size() > 5 && (line[0] | 0x20) == 'h' && (line[1] | 0x20) == 'o' && (line[2] | 0x20) == 's' && (line[3] | 0x20) == 't' && line[4] == ':')
                    host.assign(line.substr(line.find_first_not_of(' ', 5)));
            }
            const bool https = target.find("?https") != std::string_view::npos;
            head_ = std::string("HTTP/1.1 302 Found\r\nServer: upstream\r\nLocation: ") + (https ? "https://" : "http://") + host +
                    "/json\r\nContent-Length: 0" + (close ? "\r\nConnection: close\r\n\r\n" : "\r\n\r\n");
            return write({}, close);
        }
        if (target.substr(0, target.find('?')) == "/headers") {
            g_requests.fetch_add(1, std::memory_order_relaxed);
            echo_.assign(request);
            head_ = "HTTP/1.1 200 OK\r\nServer: upstream\r\nContent-Type: text/plain\r\nContent-Length: " +
                    std::to_string(echo_.size()) + (close ? "\r\nConnection: close\r\n\r\n" : "\r\n\r\n");
            return write(echo_, close);
        }
        respond(target, close);
    }

    void respond(std::string_view target, bool close) {
        g_requests.fetch_add(1, std::memory_order_relaxed);
        const std::string_view path = target.substr(0, target.find('?'));
        if (path == "/slow") {
            unsigned ms = 0;
            const std::size_t q = target.find("ms=");
            if (q != std::string_view::npos)
                std::from_chars(target.data() + q + 3, target.data() + target.size(), ms);
            auto self = shared_from_this();
            timer_.expires_after(std::chrono::milliseconds(ms));
            timer_.async_wait([self, close](const asio::error_code& ec) {
                if (ec) return;
                self->send(head(std::to_string(kJson.size()), close), kJson, close);
            });
            return;
        }
        if (path == "/json") return send(head(std::to_string(kJson.size()), close), kJson, close);
        if (path == "/big") return send(head(std::to_string(g_big.size()), close), g_big, close);
        if (path == "/page") return send(head(std::to_string(g_page.size()), close, false, "text/html; charset=utf-8"), g_page, close);
        if (path == "/pages") return send(head(std::to_string(g_pages.size()), close, false, "text/html; charset=utf-8"), g_pages, close);
        if (path == "/close") return send(head(std::to_string(kJson.size()), true), kJson, true);
        if (path == "/bighead") {  // a head of 2 KB, for a location whose head_max is below it (tests/integration.sh)
            std::string h = head(std::to_string(kJson.size()), close);
            h.insert(h.size() - 2, "X-Fill: " + std::string(2000, 'x') + "\r\n");
            return send(std::move(h), kJson, close);
        }
        if (path == "/chunked") {
            static const std::string chunks = "d\r\n{\"ok\":true,\"s\r\n" "f\r\nervice\":\"upstre\r\n" "4\r\nam\"}\r\n" "0\r\n\r\n";
            return send(head({}, close, true), chunks, close);
        }
        if (path == "/redirect") {
            head_ = "HTTP/1.1 302 Found\r\nServer: upstream\r\nLocation: http://127.0.0.1:" + std::to_string(g_port) +
                    "/json\r\nX-Powered-By: upstream\r\nContent-Length: 0" +
                    std::string(close ? "\r\nConnection: close\r\n\r\n" : "\r\n\r\n");
            return write({}, close);
        }
        if (path.ends_with("/to-landing")) {
            head_ = "HTTP/1.1 302 Found\r\nServer: upstream\r\nLocation: http://127.0.0.1:" + std::to_string(g_port) +
                    std::string(path.substr(0, path.size() - 10)) + "landing\r\nContent-Length: 0" +
                    std::string(close ? "\r\nConnection: close\r\n\r\n" : "\r\n\r\n");
            return write({}, close);
        }
        if (path == "/stats") {
            stats_ = "{\"connections\":" + std::to_string(g_connections.load()) + ",\"requests\":" +
                     std::to_string(g_requests.load()) + "}";
            return send(head(std::to_string(stats_.size()), close), stats_, close);
        }
        static const std::string_view nf = "{\"error\":\"not found\"}";
        head_ = "HTTP/1.1 404 Not Found\r\nServer: upstream\r\nContent-Type: application/json\r\nContent-Length: " +
                std::to_string(nf.size()) + (close ? "\r\nConnection: close\r\n\r\n" : "\r\n\r\n");
        write(nf, close);
    }

    void read_echo() {
        auto self = shared_from_this();
        const std::size_t want = std::min(echo_want_ - echo_.size(), buf_.size());
        socket_.async_read_some(asio::buffer(buf_.data(), want), [self](const asio::error_code& ec, std::size_t n) {
            if (ec) return self->close();
            self->echo_.append(self->buf_.data(), n);
            self->len_ = self->consumed_ = 0;
            if (self->echo_.size() < self->echo_want_) return self->read_echo();
            self->send_echo(self->echo_close_);
        });
    }
    // Minimal chunked decoder over buf_[consumed_, len_): hex size line, data, CRLF, 0 ends.
    void decode_chunks() {
        for (;;) {
            std::string_view in(buf_.data() + consumed_, len_ - consumed_);
            if (chunk_left_ == 0) {
                const std::size_t eol = in.find("\r\n");
                if (eol == std::string_view::npos) return;
                std::size_t size = 0;
                std::from_chars(in.data(), in.data() + eol, size, 16);
                consumed_ += eol + 2;
                if (size == 0) {  // last chunk: skip the trailer's CRLF when present
                    in = std::string_view(buf_.data() + consumed_, len_ - consumed_);
                    if (in.starts_with("\r\n")) consumed_ += 2;
                    chunk_done_ = true;
                    return;
                }
                chunk_left_ = size + 2;  // data + CRLF
                continue;
            }
            const std::size_t take = std::min(chunk_left_, in.size());
            if (take == 0) return;
            const std::size_t data = chunk_left_ > 2 ? std::min(take, chunk_left_ - 2) : 0;
            echo_.append(in.data(), data);
            consumed_ += take;
            chunk_left_ -= take;
        }
    }
    void read_echo_chunked() {
        if (consumed_ > 0 && consumed_ < len_) std::memmove(buf_.data(), buf_.data() + consumed_, len_ - consumed_);
        len_ -= consumed_;
        consumed_ = 0;
        auto self = shared_from_this();
        socket_.async_read_some(asio::buffer(buf_.data() + len_, buf_.size() - len_),
                                [self](const asio::error_code& ec, std::size_t n) {
                                    if (ec) return self->close();
                                    self->len_ += n;
                                    self->decode_chunks();
                                    if (self->chunk_done_) {
                                        self->echo_chunked_ = false;
                                        return self->send_echo(self->echo_close_);
                                    }
                                    self->read_echo_chunked();
                                });
    }

    void send_echo(bool close) {
        g_requests.fetch_add(1, std::memory_order_relaxed);
        head_ = "HTTP/1.1 200 OK\r\nServer: upstream\r\nX-Upstream-Port: " + std::to_string(g_port) +
                "\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                std::to_string(echo_.size()) + (close ? "\r\nConnection: close\r\n\r\n" : "\r\n\r\n");
        write(echo_, close);
    }

    void send(std::string h, std::string_view body, bool close) {
        head_ = std::move(h);
        write(body, close);
    }

    void write(std::string_view body, bool close) {
        auto self = shared_from_this();
        std::array<asio::const_buffer, 2> bufs{asio::buffer(head_), asio::buffer(body)};
        asio::async_write(socket_, bufs, [self, close](const asio::error_code& ec, std::size_t) {
            if (ec || close) return self->close();
            self->next();
        });
    }

    void tunnel_echo() {
        auto self = shared_from_this();
        socket_.async_read_some(asio::buffer(buf_.data(), buf_.size()), [self](const asio::error_code& ec, std::size_t n) {
            if (ec) return self->close();
            self->echo_.assign(self->buf_.data(), n);
            self->head_.clear();
            self->write(self->echo_, false);
        });
    }

    void next() {
        if (tunnel_) return tunnel_echo();
        if (consumed_ < len_) std::memmove(buf_.data(), buf_.data() + consumed_, len_ - consumed_);
        len_ -= consumed_;
        consumed_ = 0;
        if (skip_ > 0) return drain();
        if (len_ > 0) return process();
        read();
    }

    void drain() {  // the rest of a request body nobody wanted
        auto self = shared_from_this();
        socket_.async_read_some(asio::buffer(buf_.data(), std::min(skip_, buf_.size())),
                                [self](const asio::error_code& ec, std::size_t n) {
                                    if (ec) return self->close();
                                    self->skip_ -= n;
                                    if (self->skip_ > 0) return self->drain();
                                    self->read();
                                });
    }

    void close() {
        asio::error_code ec;
        socket_.close(ec);
    }

    asio::ip::tcp::socket socket_;
    asio::steady_timer timer_;
    std::vector<char> buf_;
    std::size_t len_ = 0;
    std::size_t consumed_ = 0;
    std::size_t skip_ = 0;
    std::string head_;
    std::string stats_;
    std::string echo_;
    std::size_t echo_want_ = 0;
    bool echo_close_ = false;
    bool echo_chunked_ = false;
    bool tunnel_ = false;
    std::size_t chunk_left_ = 0;
    bool chunk_done_ = false;
};

void accept_loop(asio::ip::tcp::acceptor& acc) {
    acc.async_accept([&acc](const asio::error_code& ec, asio::ip::tcp::socket s) {
        if (!ec) {
            g_connections.fetch_add(1, std::memory_order_relaxed);
            std::make_shared<Connection>(std::move(s))->start();
        }
        accept_loop(acc);
    });
}

}  // namespace

int main(int argc, char** argv) {
    unsigned short port = 9100;
    unsigned workers = 1;
    std::size_t big = 100 * 1024;
    std::string address = "127.0.0.1";
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view a = argv[i];
        if (a == "-p") port = static_cast<unsigned short>(std::atoi(argv[i + 1]));
        else if (a == "-w") workers = static_cast<unsigned>(std::atoi(argv[i + 1]));
        else if (a == "-b") big = static_cast<std::size_t>(std::atol(argv[i + 1]));
        else if (a == "-a") address = argv[i + 1];
        else {
            std::fprintf(stderr, "usage: agensio_upstream [-p port] [-w workers] [-b big-body-bytes] [-a address]\n");
            return 2;
        }
    }
    g_big = "{\"data\":\"" + std::string(big > 12 ? big - 12 : 0, 'x') + "\"}";
    // The page: markup around prose from a fixed generator, two words in three from a small common
    // vocabulary and the third made of syllables (a name, a term), so it compresses like a CMS page
    // (about 3:1 with gzip), not like a run of one byte; the same bytes on every start.
    {
        static constexpr const char* kWords[] = {"the", "server", "answers", "every", "request", "with", "a", "page", "that", "holds", "text",
                                                 "and", "links", "for", "its", "readers", "while", "compression", "cuts", "what", "goes",
                                                 "over", "wire", "to", "quarter", "of", "bytes", "browser", "asked", "in", "header", "it",
                                                 "sent", "which", "names", "codings", "takes", "order", "prefers", "site", "decides", "once",
                                                 "per", "answer", "type", "size", "status", "path", "visitor", "signed", "cache", "keeps",
                                                 "variant", "each", "coding", "under", "one", "key", "so", "nothing", "else", "changes", "today"};
        static constexpr const char* kSyllables[] = {"ka", "ri", "mo", "ten", "sal", "vo", "ne", "dru", "lis", "pha", "ger", "ol", "tu", "bre", "ni", "cos",
                                                     "da", "mir", "sho", "un", "pel", "ya", "fin", "ro", "ste", "zan", "le", "bim", "or", "qui", "wa", "hex"};
        std::uint32_t seed = 2463534242u;
        auto next = [&] {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            return seed;
        };
        auto word = [&]() -> std::string {
            const std::uint32_t r = next();
            if (r % 3 != 2) return kWords[(r >> 2) % (sizeof kWords / sizeof kWords[0])];
            std::string w;
            const unsigned n = 2 + (r >> 8) % 3;
            for (unsigned k = 0; k < n; ++k) w += kSyllables[(next() >> 3) % (sizeof kSyllables / sizeof kSyllables[0])];
            return w;
        };
        g_page = "<!doctype html><html><head><title>Page</title></head><body>\n";
        for (unsigned i = 0; g_page.size() < 32 * 1024; ++i) {
            g_page += "<article id=\"entry-" + std::to_string(i) + "\" class=\"post type-post status-publish\"><h2>Entry " + std::to_string(i) + "</h2><p>";
            for (unsigned w = 0; w < 60; ++w) g_page += word() + (w % 12 == 11 ? ". " : " ");
            g_page += "<a href=\"/entry/" + std::to_string(i) + "\">more</a></p></article>\n";
        }
        g_page += "</body></html>\n";
        g_pages = "<!doctype html><html><head><title>Pages</title></head><body>\n";
        for (unsigned i = 0; g_pages.size() < 512 * 1024; ++i) {
            g_pages += "<article id=\"entry-" + std::to_string(i) + "\" class=\"post type-post status-publish\"><h2>Entry " + std::to_string(i) + "</h2><p>";
            for (unsigned w = 0; w < 60; ++w) g_pages += word() + (w % 12 == 11 ? ". " : " ");
            g_pages += "<a href=\"/entry/" + std::to_string(i) + "\">more</a></p></article>\n";
        }
        g_pages += "</body></html>\n";
    }
    g_port = port;
    if (workers == 0) workers = 1;
#ifndef SO_REUSEPORT
    if (workers > 1) std::fprintf(stderr, "no SO_REUSEPORT here: one worker\n"), workers = 1;
#endif
    std::vector<std::thread> threads;
    for (unsigned w = 0; w < workers; ++w) {
        threads.emplace_back([port, address] {
            asio::io_context ctx(1);
            asio::ip::tcp::acceptor acc(ctx);
            const asio::ip::tcp::endpoint ep(asio::ip::make_address(address), port);
            acc.open(ep.protocol());
            acc.set_option(asio::socket_base::reuse_address(true));
#ifdef SO_REUSEPORT
            const int one = 1;
            ::setsockopt(acc.native_handle(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
            acc.bind(ep);
            acc.listen(4096);
            accept_loop(acc);
            ctx.run();
        });
    }
    std::printf("upstream on %s:%u, %u worker(s), /big is %zu bytes\n", address.c_str(), port, workers, g_big.size());
    std::fflush(stdout);
    for (auto& t : threads) t.join();
    return 0;
}
