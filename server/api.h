#ifndef API_H
#define API_H

#include "http_server.h"
#include "monitor_service.h"

// Registers every route of docs/API.md on the server.
void registerRoutes(HttpServer& server, MonitorService& service);

#endif
