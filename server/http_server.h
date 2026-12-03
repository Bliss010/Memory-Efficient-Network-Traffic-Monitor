#ifndef HTTP_SERVER_H
#define HTTP_SERVER_H

#include <atomic>
#include <functional>
#include <map>
#include <string>

// A small HTTP/1.1 server written by us: sockets on Windows (Winsock) and Linux/macOS (POSIX),
// one thread per connection, static files, and server-sent events for the live stream.

struct HttpRequest {
    std::string method;                          // GET, POST, OPTIONS
    std::string path;                            // "/api/run"
    std::map<std::string, std::string> query;    // decoded ?a=1&b=2 (and a form-encoded POST body)
    std::string body;
    std::string param(const std::string& name, const std::string& fallback = "") const;
};

struct HttpResponse {
    int status = 200;
    std::string contentType = "application/json";
    std::string body;
};

// Lets a handler push server-sent events until the client goes away or the server stops.
class EventStream {
public:
    virtual ~EventStream() {}
    virtual bool send(const std::string& event, const std::string& data) = 0;   // false: client gone
    virtual bool comment(const std::string& text) = 0;                           // keep-alive
    virtual bool stopping() const = 0;
};

using Handler = std::function<HttpResponse(const HttpRequest&)>;
using StreamHandler = std::function<void(const HttpRequest&, EventStream&)>;

// URL helpers (used by the server and tested on their own)
std::string urlDecode(const std::string& s);
std::map<std::string, std::string> parseQuery(const std::string& q);
bool safeStaticPath(const std::string& path);   // rejects "..", backslashes and absolute paths
std::string mimeType(const std::string& path);

class HttpServer {
public:
    HttpServer(std::string host, int port, std::string webRoot);
    void handle(const std::string& method, const std::string& path, Handler h);
    void stream(const std::string& path, StreamHandler h);
    bool run(std::string& error);                // blocks until stop()
    void stop();
    // Routes one request without a socket (used by tests and by run()).
    HttpResponse dispatch(const HttpRequest& req) const;

private:
    std::string host_, webRoot_;
    int port_;
    std::atomic<bool> stop_{false};
    std::map<std::string, Handler> routes_;          // "GET /api/health"
    std::map<std::string, StreamHandler> streams_;   // "/api/stream"
    void serveConnection(long long socket);
    HttpResponse serveStatic(const std::string& path) const;
};

#endif
