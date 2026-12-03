#include "http_server.h"

#include <cctype>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  using SocketT = SOCKET;
  static const SocketT kBadSocket = INVALID_SOCKET;
  static void closeSocket(SocketT s) { closesocket(s); }
  static const int kSendFlags = 0;
#else
  #include <arpa/inet.h>
  #include <csignal>
  #include <netinet/in.h>
  #include <sys/select.h>
  #include <sys/socket.h>
  #include <unistd.h>
  using SocketT = int;
  static const SocketT kBadSocket = -1;
  static void closeSocket(SocketT s) { close(s); }
  #ifdef MSG_NOSIGNAL
    static const int kSendFlags = MSG_NOSIGNAL;
  #else
    static const int kSendFlags = 0;
  #endif
#endif

static const size_t kMaxHeader = 16 * 1024;
static const size_t kMaxBody = 1024 * 1024;

// ---------- helpers ----------
std::string HttpRequest::param(const std::string& name, const std::string& fallback) const {
    auto it = query.find(name);
    return it == query.end() ? fallback : it->second;
}

std::string urlDecode(const std::string& s) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '+') o += ' ';
        else if (s[i] == '%' && i + 2 < s.size() && std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
                 std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
            o += static_cast<char>(std::stoi(s.substr(i + 1, 2), nullptr, 16));
            i += 2;
        } else o += s[i];
    }
    return o;
}

std::map<std::string, std::string> parseQuery(const std::string& q) {
    std::map<std::string, std::string> m;
    size_t start = 0;
    while (start < q.size()) {
        size_t amp = q.find('&', start);
        std::string pair = q.substr(start, amp == std::string::npos ? std::string::npos : amp - start);
        if (!pair.empty()) {
            size_t eq = pair.find('=');
            if (eq == std::string::npos) m[urlDecode(pair)] = "";
            else m[urlDecode(pair.substr(0, eq))] = urlDecode(pair.substr(eq + 1));
        }
        if (amp == std::string::npos) break;
        start = amp + 1;
    }
    return m;
}

bool safeStaticPath(const std::string& path) {
    if (path.empty() || path[0] != '/') return false;
    if (path.find("..") != std::string::npos || path.find('\\') != std::string::npos || path.find(':') != std::string::npos)
        return false;
    return true;
}

std::string mimeType(const std::string& path) {
    auto ends = [&](const char* ext) {
        size_t n = std::strlen(ext);
        return path.size() >= n && path.compare(path.size() - n, n, ext) == 0;
    };
    if (ends(".html")) return "text/html; charset=utf-8";
    if (ends(".js")) return "text/javascript; charset=utf-8";
    if (ends(".css")) return "text/css; charset=utf-8";
    if (ends(".json")) return "application/json";
    if (ends(".csv")) return "text/csv; charset=utf-8";
    if (ends(".svg")) return "image/svg+xml";
    if (ends(".png")) return "image/png";
    if (ends(".ico")) return "image/x-icon";
    return "application/octet-stream";
}

static const char* statusText(int s) {
    switch (s) {
        case 200: return "OK";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 413: return "Payload Too Large";
        case 500: return "Internal Server Error";
        default: return "OK";
    }
}

static bool sendAll(SocketT s, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        int n = static_cast<int>(::send(s, data.data() + sent, static_cast<int>(data.size() - sent), kSendFlags));
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

// ---------- server ----------
HttpServer::HttpServer(std::string host, int port, std::string webRoot)
    : host_(std::move(host)), webRoot_(std::move(webRoot)), port_(port) {}

void HttpServer::handle(const std::string& method, const std::string& path, Handler h) {
    routes_[method + " " + path] = std::move(h);
}

void HttpServer::stream(const std::string& path, StreamHandler h) { streams_[path] = std::move(h); }

void HttpServer::stop() { stop_ = true; }

HttpResponse HttpServer::serveStatic(const std::string& path) const {
    HttpResponse r;
    std::string p = path == "/" ? "/index.html" : path;
    if (!safeStaticPath(p)) { r.status = 400; r.body = "{\"error\":\"bad path\"}"; return r; }
    std::ifstream f(webRoot_ + p, std::ios::binary);
    if (!f) { r.status = 404; r.body = "{\"error\":\"not found\"}"; return r; }
    std::ostringstream ss;
    ss << f.rdbuf();
    r.body = ss.str();
    r.contentType = mimeType(p);
    return r;
}

HttpResponse HttpServer::dispatch(const HttpRequest& req) const {
    if (req.method == "OPTIONS") { HttpResponse r; r.status = 204; return r; }
    auto it = routes_.find(req.method + " " + req.path);
    if (it != routes_.end()) {
        try {
            return it->second(req);
        } catch (const std::exception& ex) {
            HttpResponse r;
            r.status = 500;
            r.body = std::string("{\"error\":\"") + ex.what() + "\"}";
            return r;
        }
    }
    for (const auto& kv : routes_) {                 // path exists but wrong method
        if (kv.first.substr(kv.first.find(' ') + 1) == req.path) {
            HttpResponse r; r.status = 405; r.body = "{\"error\":\"method not allowed\"}"; return r;
        }
    }
    if (req.path.rfind("/api/", 0) == 0) { HttpResponse r; r.status = 404; r.body = "{\"error\":\"no such route\"}"; return r; }
    if (req.method != "GET") { HttpResponse r; r.status = 405; r.body = "{\"error\":\"method not allowed\"}"; return r; }
    return serveStatic(req.path);
}

namespace {
class SocketEventStream : public EventStream {
public:
    SocketEventStream(SocketT s, const std::atomic<bool>& stop) : s_(s), stop_(stop) {}
    bool send(const std::string& event, const std::string& data) override {
        std::string msg = "event: " + event + "\ndata: " + data + "\n\n";
        return sendAll(s_, msg);
    }
    bool comment(const std::string& text) override { return sendAll(s_, ": " + text + "\n\n"); }
    bool stopping() const override { return stop_.load(); }
private:
    SocketT s_;
    const std::atomic<bool>& stop_;
};
}

void HttpServer::serveConnection(long long rawSocket) {
    SocketT s = static_cast<SocketT>(rawSocket);
    std::string buf;
    char chunk[4096];
    size_t headerEnd = std::string::npos;
    while (headerEnd == std::string::npos) {
        int n = static_cast<int>(::recv(s, chunk, sizeof(chunk), 0));
        if (n <= 0) { closeSocket(s); return; }
        buf.append(chunk, static_cast<size_t>(n));
        headerEnd = buf.find("\r\n\r\n");
        if (headerEnd == std::string::npos && buf.size() > kMaxHeader) { closeSocket(s); return; }
    }
    HttpRequest req;
    std::istringstream head(buf.substr(0, headerEnd));
    std::string line, target, version;
    std::getline(head, line);
    std::istringstream first(line);
    first >> req.method >> target >> version;
    size_t contentLength = 0;
    while (std::getline(head, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (name == "content-length") {
            try { contentLength = static_cast<size_t>(std::stoul(line.substr(colon + 1))); } catch (...) { contentLength = 0; }
        }
    }
    HttpResponse resp;
    bool tooBig = contentLength > kMaxBody;
    if (!tooBig) {
        req.body = buf.substr(headerEnd + 4);
        while (req.body.size() < contentLength) {
            int n = static_cast<int>(::recv(s, chunk, sizeof(chunk), 0));
            if (n <= 0) break;
            req.body.append(chunk, static_cast<size_t>(n));
        }
    }
    size_t qm = target.find('?');
    req.path = urlDecode(target.substr(0, qm));
    if (qm != std::string::npos) req.query = parseQuery(target.substr(qm + 1));
    if (req.method == "POST" && !req.body.empty() && req.body[0] != '{') {
        for (auto& kv : parseQuery(req.body)) req.query[kv.first] = kv.second;   // form-encoded body
    }

    auto st = streams_.find(req.path);
    if (!tooBig && req.method == "GET" && st != streams_.end()) {
        std::string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n"
                              "Access-Control-Allow-Origin: *\r\nConnection: keep-alive\r\n\r\n";
        if (sendAll(s, headers)) {
            SocketEventStream es(s, stop_);
            st->second(req, es);
        }
        closeSocket(s);
        return;
    }
    if (tooBig) { resp.status = 413; resp.body = "{\"error\":\"request too large\"}"; }
    else resp = dispatch(req);

    std::ostringstream out;
    out << "HTTP/1.1 " << resp.status << ' ' << statusText(resp.status) << "\r\n"
        << "Content-Type: " << resp.contentType << "\r\n"
        << "Content-Length: " << resp.body.size() << "\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        << "Access-Control-Allow-Headers: Content-Type\r\n"
        << "Cache-Control: no-store\r\nConnection: close\r\n\r\n";
    sendAll(s, out.str() + resp.body);
    closeSocket(s);
}

bool HttpServer::run(std::string& error) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { error = "WSAStartup failed"; return false; }
#else
    std::signal(SIGPIPE, SIG_IGN);              // a closed browser tab must not kill the server
#endif
    SocketT listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener == kBadSocket) { error = "cannot create socket"; return false; }
    int yes = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<unsigned short>(port_));
    if (inet_pton(AF_INET, host_.c_str(), &addr.sin_addr) != 1) { error = "bad host " + host_; closeSocket(listener); return false; }
    if (::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        error = "cannot listen on " + host_ + ":" + std::to_string(port_) + " (is the port already in use?)";
        closeSocket(listener);
        return false;
    }
    ::listen(listener, 64);
    while (!stop_) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(listener, &set);
        timeval tv{0, 300000};                   // wake up regularly to notice stop()
        int ready = ::select(static_cast<int>(listener) + 1, &set, nullptr, nullptr, &tv);
        if (ready <= 0) continue;
        SocketT client = ::accept(listener, nullptr, nullptr);
        if (client == kBadSocket) continue;
        std::thread([this, client] { serveConnection(static_cast<long long>(client)); }).detach();
    }
    closeSocket(listener);
#ifdef _WIN32
    WSACleanup();
#endif
    return true;
}
