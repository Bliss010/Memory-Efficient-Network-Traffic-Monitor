// monitor-server: Sketch-Radar's REST API and live stream for the analyst console in web/.
//   monitor-server [--host 127.0.0.1] [--port 8080] [--root .] [--no-open]
// Opens the analyst console in the default browser unless --no-open is given or PORT is set (hosting).
// The root folder must contain data/, models/, results/ and web/.
#include <csignal>
#include <cstdlib>
#include <chrono>
#include <iostream>
#include <thread>
#include <string>
#include "api.h"

static HttpServer* g_server = nullptr;
static volatile std::sig_atomic_t g_signal = 0;
static void onSignal(int sig) {
    g_signal = sig;
    if (g_server) g_server->stop();
}

int main(int argc, char** argv) {
    std::string host = "127.0.0.1", root = ".";
    int port = 8080;
    bool openBrowser = true;
    if (const char* envPort = std::getenv("PORT")) { port = std::atoi(envPort); openBrowser = false; }   // hosting services set PORT
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return i + 1 < argc ? argv[++i] : ""; };
        if (a == "--host") host = next();
        else if (a == "--port") port = std::atoi(next().c_str());
        else if (a == "--root") root = next();
        else if (a == "--no-open") openBrowser = false;
        else { std::cerr << "Usage: monitor-server [--host 127.0.0.1] [--port 8080] [--root .] [--no-open]\n"; return 1; }
    }
    if (port <= 0 || port > 65535) { std::cerr << "Invalid port\n"; return 1; }

    MonitorService service(root + "/data", root + "/models", root + "/results");
    HttpServer server(host, port, root + "/web");
    registerRoutes(server, service);
    g_server = &server;
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    std::string base = "http://" + std::string(host == "0.0.0.0" ? "localhost" : host) + ":" + std::to_string(port);
    std::cout << "Sketch-Radar: network attack detection in kilobytes\n"
              << "Analyst console: " << base << "/console.html\n"
              << "Project page:    " << base << "/\n"
              << service.datasets().size() << " datasets in " << root << "/data.\n"
              << "Keep this window open while you use the console. Ctrl+C to stop.\n" << std::flush;
    if (openBrowser) {
        // Open the console in the default browser shortly after the server starts listening.
        std::string url = base + "/console.html";
        std::thread([url] {
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
#ifdef _WIN32
            std::string cmd = "start \"\" \"" + url + "\"";
#elif __APPLE__
            std::string cmd = "open \"" + url + "\" >/dev/null 2>&1";
#else
            std::string cmd = "xdg-open \"" + url + "\" >/dev/null 2>&1";
#endif
            if (std::system(cmd.c_str()) != 0) std::cout << "Open " << url << " in your browser.\n" << std::flush;
        }).detach();
    }
    std::string error;
    if (!server.run(error)) { std::cerr << error << "\n"; return 1; }
    service.stop();
    std::cout << "Server stopped" << (g_signal ? " by signal " + std::to_string(static_cast<int>(g_signal)) +
                                      (g_signal == SIGINT ? " (SIGINT)" : g_signal == SIGTERM ? " (SIGTERM)" : "") : std::string())
              << ".\n" << std::flush;
    return 0;
}
