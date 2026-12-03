// monitor-server: the REST API and live stream for the analyst console in web/.
//   monitor-server [--host 127.0.0.1] [--port 8080] [--root .]
// The root folder must contain data/, models/, results/ and web/.
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include "api.h"

static HttpServer* g_server = nullptr;
static void onSignal(int) { if (g_server) g_server->stop(); }

int main(int argc, char** argv) {
    std::string host = "127.0.0.1", root = ".";
    int port = 8080;
    if (const char* envPort = std::getenv("PORT")) port = std::atoi(envPort);   // hosting services set PORT
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return i + 1 < argc ? argv[++i] : ""; };
        if (a == "--host") host = next();
        else if (a == "--port") port = std::atoi(next().c_str());
        else if (a == "--root") root = next();
        else { std::cerr << "Usage: monitor-server [--host 127.0.0.1] [--port 8080] [--root .]\n"; return 1; }
    }
    if (port <= 0 || port > 65535) { std::cerr << "Invalid port\n"; return 1; }

    MonitorService service(root + "/data", root + "/models", root + "/results");
    HttpServer server(host, port, root + "/web");
    registerRoutes(server, service);
    g_server = &server;
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    std::cout << "Serving http://" << (host == "0.0.0.0" ? "localhost" : host) << ":" << port << "/  ("
              << service.datasets().size() << " datasets in " << root << "/data). Ctrl+C to stop.\n" << std::flush;
    std::string error;
    if (!server.run(error)) { std::cerr << error << "\n"; return 1; }
    service.stop();
    std::cout << "Server stopped.\n";
    return 0;
}
