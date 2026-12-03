#ifndef EXPORT_H
#define EXPORT_H

#include <iostream>
#include <string>
#include "engine.h"

// Prints a readable summary of one run (top-k, alerts, detection, memory, accuracy).
void printSummary(std::ostream& out, const EngineSettings& s, const EngineResults& r);

// Saves the top-k lists and alerts to CSV files in folder (topk.csv, alerts.csv).
bool saveResults(const std::string& folder, const EngineResults& r, std::ostream& err);

// Saves everything the dashboard needs for one run as JSON.
bool saveDashboardJson(const std::string& path, const std::string& dataset,
                       const EngineSettings& s, const EngineResults& r, std::ostream& err);

// Writes the same JSON to any stream (used by the server's /api/run).
void writeDashboardJson(std::ostream& o, const std::string& dataset, const EngineSettings& s, const EngineResults& r);

#endif
